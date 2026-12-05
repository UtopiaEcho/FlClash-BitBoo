package xhttp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"time"
)

const bitbooBpskV2Context = "bpsk-v2 auth subkey"

var blake3IV = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var blake3MsgPerm = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

const (
	b3ChunkStart       = uint32(1 << 0)
	b3ChunkEnd         = uint32(1 << 1)
	b3Root             = uint32(1 << 3)
	b3DeriveKeyContext = uint32(1 << 5)
	b3DeriveKeyMat     = uint32(1 << 6)
)

func b3G(s *[16]uint32, a, b, c, d int, mx, my uint32) {
	s[a] = s[a] + s[b] + mx
	s[d] = bits.RotateLeft32(s[d]^s[a], -16)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -12)
	s[a] = s[a] + s[b] + my
	s[d] = bits.RotateLeft32(s[d]^s[a], -8)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -7)
}

func b3Compress(cv [8]uint32, block []byte, counter uint64, blockLen uint32, flags uint32) [8]uint32 {
	var padded [64]byte
	copy(padded[:], block)
	var m [16]uint32
	for i := 0; i < 16; i++ {
		m[i] = binary.LittleEndian.Uint32(padded[i*4:])
	}
	s := [16]uint32{
		cv[0], cv[1], cv[2], cv[3],
		cv[4], cv[5], cv[6], cv[7],
		blake3IV[0], blake3IV[1], blake3IV[2], blake3IV[3],
		uint32(counter), uint32(counter >> 32), blockLen, flags,
	}
	for r := 0; r < 7; r++ {
		b3G(&s, 0, 4, 8, 12, m[0], m[1])
		b3G(&s, 1, 5, 9, 13, m[2], m[3])
		b3G(&s, 2, 6, 10, 14, m[4], m[5])
		b3G(&s, 3, 7, 11, 15, m[6], m[7])
		b3G(&s, 0, 5, 10, 15, m[8], m[9])
		b3G(&s, 1, 6, 11, 12, m[10], m[11])
		b3G(&s, 2, 7, 8, 13, m[12], m[13])
		b3G(&s, 3, 4, 9, 14, m[14], m[15])
		if r < 6 {
			var next [16]uint32
			for i := 0; i < 16; i++ {
				next[i] = m[blake3MsgPerm[i]]
			}
			m = next
		}
	}
	var out [8]uint32
	for i := 0; i < 8; i++ {
		out[i] = s[i] ^ s[i+8]
	}
	return out
}

func b3SingleChunk(cv [8]uint32, data []byte, baseFlags uint32) [8]uint32 {
	if len(data) == 0 {
		return b3Compress(cv, nil, 0, 0, baseFlags|b3ChunkStart|b3ChunkEnd|b3Root)
	}
	cur := cv
	for off := 0; off < len(data); off += 64 {
		end := off + 64
		if end > len(data) {
			end = len(data)
		}
		fl := baseFlags
		if off == 0 {
			fl |= b3ChunkStart
		}
		if end == len(data) {
			fl |= b3ChunkEnd | b3Root
		}
		cur = b3Compress(cur, data[off:end], 0, uint32(end-off), fl)
	}
	return cur
}

func blake3DeriveKey32(context, material []byte) [32]byte {
	ctxCV := b3SingleChunk(blake3IV, context, b3DeriveKeyContext)
	outCV := b3SingleChunk(ctxCV, material, b3DeriveKeyMat)
	var out [32]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], outCV[i])
	}
	return out
}

// GenerateBitBooBpskV2 builds the 80-char Base64 x-bt-sig header for BitBoo XHTTP nodes.
func GenerateBitBooBpskV2(psk string) (string, error) {
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	mat := make([]byte, len(psk)+32)
	copy(mat, psk)
	copy(mat[len(psk):], salt[:])
	subkey := blake3DeriveKey32([]byte(bitbooBpskV2Context), mat)

	block, err := aes.NewCipher(subkey[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	var pt [11]byte
	pt[0] = 0x02
	binary.BigEndian.PutUint64(pt[1:9], uint64(time.Now().Unix()))
	pt[9] = 0x00
	pt[10] = 0x00

	var nonce [12]byte
	sealed := gcm.Seal(nil, nonce[:], pt[:], nil)

	var token [59]byte
	copy(token[:32], salt[:])
	copy(token[32:], sealed)
	return base64.StdEncoding.EncodeToString(token[:]), nil
}
