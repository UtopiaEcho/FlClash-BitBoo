import sys
from pathlib import Path

cfg_path = Path(sys.argv[1])
src = cfg_path.read_text(encoding="utf-8")

old_block = """func (c *Config) GetRequestHeader() http.Header {
\th := http.Header{}
\tfor k, v := range c.Headers {
\t\th.Set(k, v)
\t}
\tTryDefaultHeadersWith(h, "fetch")
\treturn h
}"""

new_block = """func (c *Config) GetRequestHeader() http.Header {
\th := http.Header{}
\tvar bitbooPSK string
\tfor k, v := range c.Headers {
\t\tif strings.EqualFold(k, "auth-psk") || strings.EqualFold(k, "x-bitboo-psk") {
\t\t\tbitbooPSK = v
\t\t\tcontinue
\t\t}
\t\th.Set(k, v)
\t}
\tTryDefaultHeadersWith(h, "fetch")
\tif bitbooPSK != "" {
\t\tif sig, err := GenerateBitBooBpskV2(bitbooPSK); err == nil {
\t\t\th.Set("x-bt-sig", sig)
\t\t}
\t}
\treturn h
}"""

if old_block not in src:
    raise SystemExit("ERROR: GetRequestHeader() target block not found in config.go")

src = src.replace(old_block, new_block, 1)
cfg_path.write_text(src, encoding="utf-8")
print("Successfully patched", cfg_path)
