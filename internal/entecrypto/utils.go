// Copied from github.com/ente/ente cli/internal/crypto/utils.go at commit
// d7115b1ee4e7a98908d029923ed864e3328ae2b9 (AGPL-3.0), trimmed to what the
// bridge needs. Keep in step with Ente when its formats change.
package entecrypto

func memZero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func xorBuf(out, in []byte) {
	for i := range out {
		out[i] ^= in[i]
	}
}

func bufInc(n []byte) {
	c := 1

	for i := range n {
		c += int(n[i])
		n[i] = byte(c)
		c >>= 8
	}
}
