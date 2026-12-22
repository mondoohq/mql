// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto/sha512"
	"crypto/subtle"
	"strconv"
	"strings"
)

const (
	sha512CryptPrefix        = "$6$"
	sha512CryptDefaultRounds = 5000
	sha512CryptMinRounds     = 1000
	// sha512CryptMaxRounds is far above what crypt(3) uses unless told
	// otherwise and keeps a hash that asks for the 999,999,999 rounds the
	// format allows from stalling a scan.
	sha512CryptMaxRounds = 1_000_000
	sha512CryptMaxSalt   = 16
)

// verifySHA512Crypt reports whether hash is the SHA-512-crypt ("$6$") hash of
// password. known is false when the hash cannot be read or asks for more work
// than a scan should spend on it.
func verifySHA512Crypt(password, hash string) (match bool, known bool) {
	rest, ok := strings.CutPrefix(hash, sha512CryptPrefix)
	if !ok {
		return false, false
	}
	rounds := sha512CryptDefaultRounds
	if after, ok := strings.CutPrefix(rest, "rounds="); ok {
		num, tail, ok := strings.Cut(after, "$")
		n, err := strconv.Atoi(num)
		if !ok || err != nil || n > sha512CryptMaxRounds {
			return false, false
		}
		rounds, rest = max(n, sha512CryptMinRounds), tail
	}
	salt, digest, ok := strings.Cut(rest, "$")
	if !ok || digest == "" {
		return false, false
	}
	salt = salt[:min(len(salt), sha512CryptMaxSalt)]
	got := sha512Crypt([]byte(password), []byte(salt), rounds)
	return subtle.ConstantTimeCompare([]byte(got), []byte(digest)) == 1, true
}

// sha512Crypt computes the encoded digest of the SHA-512 scheme of crypt(3), as
// specified at https://www.akkadia.org/drepper/SHA-crypt.txt.
func sha512Crypt(password, salt []byte, rounds int) string {
	// repeatTo repeats a digest until it is n bytes long.
	repeatTo := func(digest []byte, n int) []byte {
		return bytes.Repeat(digest, n/len(digest)+1)[:n]
	}
	sum := func(parts ...[]byte) []byte {
		d := sha512.Sum512(bytes.Join(parts, nil))
		return d[:]
	}

	b := sum(password, salt, password)
	a := [][]byte{password, salt, repeatTo(b, len(password))}
	for n := len(password); n > 0; n >>= 1 {
		if n&1 != 0 {
			a = append(a, b)
		} else {
			a = append(a, password)
		}
	}
	digest := sum(a...)

	p := repeatTo(sum(bytes.Repeat(password, len(password))), len(password))
	s := repeatTo(sum(bytes.Repeat(salt, 16+int(digest[0]))), len(salt))

	for i := range rounds {
		var parts [][]byte
		if i%2 != 0 {
			parts = append(parts, p)
		} else {
			parts = append(parts, digest)
		}
		if i%3 != 0 {
			parts = append(parts, s)
		}
		if i%7 != 0 {
			parts = append(parts, p)
		}
		if i%2 != 0 {
			parts = append(parts, digest)
		} else {
			parts = append(parts, p)
		}
		digest = sum(parts...)
	}

	const alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := make([]byte, 0, 86)
	encode := func(v uint32, n int) {
		for range n {
			out = append(out, alphabet[v&0x3f])
			v >>= 6
		}
	}
	// The digest is encoded three bytes at a time, each group a rotation of
	// (i, i+21, i+42).
	for i := range 21 {
		x, y, z := digest[i], digest[i+21], digest[i+42]
		switch i % 3 {
		case 1:
			x, y, z = y, z, x
		case 2:
			x, y, z = z, x, y
		}
		encode(uint32(x)<<16|uint32(y)<<8|uint32(z), 4)
	}
	encode(uint32(digest[63]), 2)
	return string(out)
}
