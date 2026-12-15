// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package authorizedkeys

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorizedKeyParser(t *testing.T) {

	content := `
# Comments allowed at start of line
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDYuKamN4JXNYmolm+A9hM+xYanupG1VgbM/k0NwPiIPUdiU82IPbP7bunsngnOatSDyCrKrhL9FV3wuHFFBX0QE9KpS8bcIcT3ySsi3wgYV95P7anb7YhliDDx2w/QB97kCnAKjGFS1yphS6px0i9B29tGVJa22ODs/hebIKUCYKC9/+fnZ+bIqte1HctDP2lDBzMa/7j8BUXSwnTDXtAuEz5eSMIpv1ZdUdaSuO8xFbB0xrBHQJKuqboLPo3NSOCg6uhopO6GucZuNLJnqVLkyEPTKH0nv/8smz/q3v1GOGz8ZS0DIpkretKZmRB1VDhNqsAiOAWUTmg56xO7VZnlEvQRtyG8qyQHjlj6SDGtvxPDY58lz5nhIV9K6L7gHrOIcbSif5ZCt0e4DrKGaYXgH+mwIh2TMC2OCU6Xr6FRVQ9fBhilqMXuFIIezShN0hZb6mUCLkLVOzBBRKuz17S2a8twsuxix7ixqJPsIF3sI88tbxrFkSGSM02dhrmyZbkMr586rktVBB4T+8A28HJr4l9jkU0uk3l3le5bMcXhEuDkJUBnwEXEXfZa8Lw4sg2VuFgw0Ah0kw0/mAorpsFahXstNgrHhy3HoPKDCw/a/sXL4+fE72I1L96Lb7HOxTrdhEGnd65W4mPlTnbGW9YDQqTfZgRlpuffqQuWWYXolw== user@example.net
from="*.sales.example.net,!pc.sales.example.net" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDYuKamN4JXNYmolm+A9hM+xYanupG1VgbM/k0NwPiIPUdiU82IPbP7bunsngnOatSDyCrKrhL9FV3wuHFFBX0QE9KpS8bcIcT3ySsi3wgYV95P7anb7YhliDDx2w/QB97kCnAKjGFS1yphS6px0i9B29tGVJa22ODs/hebIKUCYKC9/+fnZ+bIqte1HctDP2lDBzMa/7j8BUXSwnTDXtAuEz5eSMIpv1ZdUdaSuO8xFbB0xrBHQJKuqboLPo3NSOCg6uhopO6GucZuNLJnqVLkyEPTKH0nv/8smz/q3v1GOGz8ZS0DIpkretKZmRB1VDhNqsAiOAWUTmg56xO7VZnlEvQRtyG8qyQHjlj6SDGtvxPDY58lz5nhIV9K6L7gHrOIcbSif5ZCt0e4DrKGaYXgH+mwIh2TMC2OCU6Xr6FRVQ9fBhilqMXuFIIezShN0hZb6mUCLkLVOzBBRKuz17S2a8twsuxix7ixqJPsIF3sI88tbxrFkSGSM02dhrmyZbkMr586rktVBB4T+8A28HJr4l9jkU0uk3l3le5bMcXhEuDkJUBnwEXEXfZa8Lw4sg2VuFgw0Ah0kw0/mAorpsFahXstNgrHhy3HoPKDCw/a/sXL4+fE72I1L96Lb7HOxTrdhEGnd65W4mPlTnbGW9YDQqTfZgRlpuffqQuWWYXolw== john@example.net
command="dump /home",no-pty,no-port-forwarding ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDYuKamN4JXNYmolm+A9hM+xYanupG1VgbM/k0NwPiIPUdiU82IPbP7bunsngnOatSDyCrKrhL9FV3wuHFFBX0QE9KpS8bcIcT3ySsi3wgYV95P7anb7YhliDDx2w/QB97kCnAKjGFS1yphS6px0i9B29tGVJa22ODs/hebIKUCYKC9/+fnZ+bIqte1HctDP2lDBzMa/7j8BUXSwnTDXtAuEz5eSMIpv1ZdUdaSuO8xFbB0xrBHQJKuqboLPo3NSOCg6uhopO6GucZuNLJnqVLkyEPTKH0nv/8smz/q3v1GOGz8ZS0DIpkretKZmRB1VDhNqsAiOAWUTmg56xO7VZnlEvQRtyG8qyQHjlj6SDGtvxPDY58lz5nhIV9K6L7gHrOIcbSif5ZCt0e4DrKGaYXgH+mwIh2TMC2OCU6Xr6FRVQ9fBhilqMXuFIIezShN0hZb6mUCLkLVOzBBRKuz17S2a8twsuxix7ixqJPsIF3sI88tbxrFkSGSM02dhrmyZbkMr586rktVBB4T+8A28HJr4l9jkU0uk3l3le5bMcXhEuDkJUBnwEXEXfZa8Lw4sg2VuFgw0Ah0kw0/mAorpsFahXstNgrHhy3HoPKDCw/a/sXL4+fE72I1L96Lb7HOxTrdhEGnd65W4mPlTnbGW9YDQqTfZgRlpuffqQuWWYXolw== example.net
permitopen="192.0.2.1:80",permitopen="192.0.2.2:25" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDYuKamN4JXNYmolm+A9hM+xYanupG1VgbM/k0NwPiIPUdiU82IPbP7bunsngnOatSDyCrKrhL9FV3wuHFFBX0QE9KpS8bcIcT3ySsi3wgYV95P7anb7YhliDDx2w/QB97kCnAKjGFS1yphS6px0i9B29tGVJa22ODs/hebIKUCYKC9/+fnZ+bIqte1HctDP2lDBzMa/7j8BUXSwnTDXtAuEz5eSMIpv1ZdUdaSuO8xFbB0xrBHQJKuqboLPo3NSOCg6uhopO6GucZuNLJnqVLkyEPTKH0nv/8smz/q3v1GOGz8ZS0DIpkretKZmRB1VDhNqsAiOAWUTmg56xO7VZnlEvQRtyG8qyQHjlj6SDGtvxPDY58lz5nhIV9K6L7gHrOIcbSif5ZCt0e4DrKGaYXgH+mwIh2TMC2OCU6Xr6FRVQ9fBhilqMXuFIIezShN0hZb6mUCLkLVOzBBRKuz17S2a8twsuxix7ixqJPsIF3sI88tbxrFkSGSM02dhrmyZbkMr586rktVBB4T+8A28HJr4l9jkU0uk3l3le5bMcXhEuDkJUBnwEXEXfZa8Lw4sg2VuFgw0Ah0kw0/mAorpsFahXstNgrHhy3HoPKDCw/a/sXL4+fE72I1L96Lb7HOxTrdhEGnd65W4mPlTnbGW9YDQqTfZgRlpuffqQuWWYXolw==
permitlisten="localhost:8080",permitopen="localhost:22000" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDYuKamN4JXNYmolm+A9hM+xYanupG1VgbM/k0NwPiIPUdiU82IPbP7bunsngnOatSDyCrKrhL9FV3wuHFFBX0QE9KpS8bcIcT3ySsi3wgYV95P7anb7YhliDDx2w/QB97kCnAKjGFS1yphS6px0i9B29tGVJa22ODs/hebIKUCYKC9/+fnZ+bIqte1HctDP2lDBzMa/7j8BUXSwnTDXtAuEz5eSMIpv1ZdUdaSuO8xFbB0xrBHQJKuqboLPo3NSOCg6uhopO6GucZuNLJnqVLkyEPTKH0nv/8smz/q3v1GOGz8ZS0DIpkretKZmRB1VDhNqsAiOAWUTmg56xO7VZnlEvQRtyG8qyQHjlj6SDGtvxPDY58lz5nhIV9K6L7gHrOIcbSif5ZCt0e4DrKGaYXgH+mwIh2TMC2OCU6Xr6FRVQ9fBhilqMXuFIIezShN0hZb6mUCLkLVOzBBRKuz17S2a8twsuxix7ixqJPsIF3sI88tbxrFkSGSM02dhrmyZbkMr586rktVBB4T+8A28HJr4l9jkU0uk3l3le5bMcXhEuDkJUBnwEXEXfZa8Lw4sg2VuFgw0Ah0kw0/mAorpsFahXstNgrHhy3HoPKDCw/a/sXL4+fE72I1L96Lb7HOxTrdhEGnd65W4mPlTnbGW9YDQqTfZgRlpuffqQuWWYXolw==
tunnel="0",command="sh /etc/netstart tun0" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDYuKamN4JXNYmolm+A9hM+xYanupG1VgbM/k0NwPiIPUdiU82IPbP7bunsngnOatSDyCrKrhL9FV3wuHFFBX0QE9KpS8bcIcT3ySsi3wgYV95P7anb7YhliDDx2w/QB97kCnAKjGFS1yphS6px0i9B29tGVJa22ODs/hebIKUCYKC9/+fnZ+bIqte1HctDP2lDBzMa/7j8BUXSwnTDXtAuEz5eSMIpv1ZdUdaSuO8xFbB0xrBHQJKuqboLPo3NSOCg6uhopO6GucZuNLJnqVLkyEPTKH0nv/8smz/q3v1GOGz8ZS0DIpkretKZmRB1VDhNqsAiOAWUTmg56xO7VZnlEvQRtyG8qyQHjlj6SDGtvxPDY58lz5nhIV9K6L7gHrOIcbSif5ZCt0e4DrKGaYXgH+mwIh2TMC2OCU6Xr6FRVQ9fBhilqMXuFIIezShN0hZb6mUCLkLVOzBBRKuz17S2a8twsuxix7ixqJPsIF3sI88tbxrFkSGSM02dhrmyZbkMr586rktVBB4T+8A28HJr4l9jkU0uk3l3le5bMcXhEuDkJUBnwEXEXfZa8Lw4sg2VuFgw0Ah0kw0/mAorpsFahXstNgrHhy3HoPKDCw/a/sXL4+fE72I1L96Lb7HOxTrdhEGnd65W4mPlTnbGW9YDQqTfZgRlpuffqQuWWYXolw== jane@example.net
restrict,command="uptime" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDYuKamN4JXNYmolm+A9hM+xYanupG1VgbM/k0NwPiIPUdiU82IPbP7bunsngnOatSDyCrKrhL9FV3wuHFFBX0QE9KpS8bcIcT3ySsi3wgYV95P7anb7YhliDDx2w/QB97kCnAKjGFS1yphS6px0i9B29tGVJa22ODs/hebIKUCYKC9/+fnZ+bIqte1HctDP2lDBzMa/7j8BUXSwnTDXtAuEz5eSMIpv1ZdUdaSuO8xFbB0xrBHQJKuqboLPo3NSOCg6uhopO6GucZuNLJnqVLkyEPTKH0nv/8smz/q3v1GOGz8ZS0DIpkretKZmRB1VDhNqsAiOAWUTmg56xO7VZnlEvQRtyG8qyQHjlj6SDGtvxPDY58lz5nhIV9K6L7gHrOIcbSif5ZCt0e4DrKGaYXgH+mwIh2TMC2OCU6Xr6FRVQ9fBhilqMXuFIIezShN0hZb6mUCLkLVOzBBRKuz17S2a8twsuxix7ixqJPsIF3sI88tbxrFkSGSM02dhrmyZbkMr586rktVBB4T+8A28HJr4l9jkU0uk3l3le5bMcXhEuDkJUBnwEXEXfZa8Lw4sg2VuFgw0Ah0kw0/mAorpsFahXstNgrHhy3HoPKDCw/a/sXL4+fE72I1L96Lb7HOxTrdhEGnd65W4mPlTnbGW9YDQqTfZgRlpuffqQuWWYXolw== user@example.net
restrict,pty,command="nethack" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDYuKamN4JXNYmolm+A9hM+xYanupG1VgbM/k0NwPiIPUdiU82IPbP7bunsngnOatSDyCrKrhL9FV3wuHFFBX0QE9KpS8bcIcT3ySsi3wgYV95P7anb7YhliDDx2w/QB97kCnAKjGFS1yphS6px0i9B29tGVJa22ODs/hebIKUCYKC9/+fnZ+bIqte1HctDP2lDBzMa/7j8BUXSwnTDXtAuEz5eSMIpv1ZdUdaSuO8xFbB0xrBHQJKuqboLPo3NSOCg6uhopO6GucZuNLJnqVLkyEPTKH0nv/8smz/q3v1GOGz8ZS0DIpkretKZmRB1VDhNqsAiOAWUTmg56xO7VZnlEvQRtyG8qyQHjlj6SDGtvxPDY58lz5nhIV9K6L7gHrOIcbSif5ZCt0e4DrKGaYXgH+mwIh2TMC2OCU6Xr6FRVQ9fBhilqMXuFIIezShN0hZb6mUCLkLVOzBBRKuz17S2a8twsuxix7ixqJPsIF3sI88tbxrFkSGSM02dhrmyZbkMr586rktVBB4T+8A28HJr4l9jkU0uk3l3le5bMcXhEuDkJUBnwEXEXfZa8Lw4sg2VuFgw0Ah0kw0/mAorpsFahXstNgrHhy3HoPKDCw/a/sXL4+fE72I1L96Lb7HOxTrdhEGnd65W4mPlTnbGW9YDQqTfZgRlpuffqQuWWYXolw== user@example.net
no-touch-required sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBDisiCPxccUDt150qVkIZ5xc0qNyijG8i/WpAfENu2KBe3VXRBo0LxG7d+MMldTzC7QUjptAnZ2m1yyKgcK458sAAAAEc3NoOg== user@example.net
`

	res, err := Parse(strings.NewReader(content))
	entries := res.Entries
	require.NoError(t, err)
	assert.Equal(t, 9, len(entries))
	assert.Equal(t, "user@example.net", entries[0].Label)
	assert.Equal(t, "ssh-rsa", entries[0].Type)

	// Line is the physical 1-based line in the file: the first key sits on
	// line 3 (after a leading blank line and a comment), and the next on line 4.
	assert.Equal(t, int64(3), entries[0].Line)
	assert.Equal(t, int64(4), entries[1].Line)

	// The ssh-rsa fixture is a 4096-bit RSA key, so Bits reports its modulus
	// size in bits.
	assert.Equal(t, int64(4096), entries[0].Bits())

	assert.Equal(t, "AAAAB3NzaC1yc2EAAAADAQABAAACAQDYuKamN4JXNYmolm+A9hM+xYanupG1VgbM/k0NwPiIPUdiU82IPbP7bunsngnOatSDyCrKrhL9FV3wuHFFBX0QE9KpS8bcIcT3ySsi3wgYV95P7anb7YhliDDx2w/QB97kCnAKjGFS1yphS6px0i9B29tGVJa22ODs/hebIKUCYKC9/+fnZ+bIqte1HctDP2lDBzMa/7j8BUXSwnTDXtAuEz5eSMIpv1ZdUdaSuO8xFbB0xrBHQJKuqboLPo3NSOCg6uhopO6GucZuNLJnqVLkyEPTKH0nv/8smz/q3v1GOGz8ZS0DIpkretKZmRB1VDhNqsAiOAWUTmg56xO7VZnlEvQRtyG8qyQHjlj6SDGtvxPDY58lz5nhIV9K6L7gHrOIcbSif5ZCt0e4DrKGaYXgH+mwIh2TMC2OCU6Xr6FRVQ9fBhilqMXuFIIezShN0hZb6mUCLkLVOzBBRKuz17S2a8twsuxix7ixqJPsIF3sI88tbxrFkSGSM02dhrmyZbkMr586rktVBB4T+8A28HJr4l9jkU0uk3l3le5bMcXhEuDkJUBnwEXEXfZa8Lw4sg2VuFgw0Ah0kw0/mAorpsFahXstNgrHhy3HoPKDCw/a/sXL4+fE72I1L96Lb7HOxTrdhEGnd65W4mPlTnbGW9YDQqTfZgRlpuffqQuWWYXolw==", entries[0].Base64Key())
}

// ed25519 public key used by the long-line tests.
const longLineTestKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGqaL8uRjdQQKUY9KQtT8OjKsHoy0fuULUq559ia82NJ"

// longFromOption returns a from="..." option listing 12,000 addresses
// (about 150 KB), the shape of a large allow list that sshd accepts.
func longFromOption() string {
	var b strings.Builder
	b.WriteString(`from="`)
	for a := range 2 {
		for c := range 30 {
			for d := range 200 {
				fmt.Fprintf(&b, "10.%d.%d.%d,", a, c, d)
			}
		}
	}
	b.WriteString(`127.0.0.1"`)
	return b.String()
}

// sshd reads authorized_keys with getline(3), so a line of any length is
// one entry and the keys after it are still accepted. A parser that stops
// at a long line hides every later key from the scan.
func TestParseKeepsKeysAfterLongLine(t *testing.T) {
	long := longFromOption() + " " + longLineTestKey + " long-options"
	require.Greater(t, len(long), 64*1024)
	content := longLineTestKey + " first\n" + long + "\n" + longLineTestKey + " hidden-after-long-line\n"

	res, err := Parse(strings.NewReader(content))
	entries := res.Entries
	require.NoError(t, err)
	require.Len(t, entries, 3)
	assert.Equal(t, "long-options", entries[1].Label)
	assert.Equal(t, int64(2), entries[1].Line)
	require.Len(t, entries[1].Options, 1)
	assert.True(t, strings.HasSuffix(entries[1].Options[0], `127.0.0.1"`))
	assert.Equal(t, "hidden-after-long-line", entries[2].Label)
	assert.Equal(t, int64(3), entries[2].Line)
}

// A line too long to read must fail the parse rather than return the keys
// read so far as if they were the whole file.
func TestParseErrorsOnLineOverLimit(t *testing.T) {
	content := longLineTestKey + " first\n" + strings.Repeat("x", maxLineBytes+1) + "\n" + longLineTestKey + " after\n"
	_, err := Parse(strings.NewReader(content))
	require.Error(t, err)
}

// Keys measured on alpine:3.25 (OpenSSH_10.6p2), 2026-12-05, generated with
// ssh-keygen -t ed25519 and ssh-keygen -t mldsa44-ed25519. The fingerprints
// in the tests are what `ssh-keygen -lf` printed for the authorized_keys file.
const (
	measuredUserEd25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICrByfaSH9rrofQE338G1mI3gAMCqtwz8yBw/SIGkh1D ed@test"
	measuredUserMLDSA   = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVApvDqBiwcyeb4DcPB7OBUjOguiykr5r0XaPQz94jbcdDvjk9JPU5puhMLUSFweSnQAG3ZqtJmcYSuQmxmUzJWiwVkYdkXbB3vY35vZfbO1/tnGlkTeU6qr5B17W1HSXbMqsB9nfIDgFoaGXQPo2bxT4ZPgZOKoNhWRQD7IdgKItJwJBd03BdT3iKpDsYmM5ywMoS1Duj45YUp7V2DoqCmEKqVC1HTrsOQ157hGrp2hfDcqleWzpETvlZkgn3y+NmMsBmWDERXKvzXcPQ7qeBJTbl6q5K3mCNTg3Wqynl0bccoGkodB0lBxI9roBvTNQ5UUVEARaztLBSuWAQsheSYN5H1Uc2QCWNC+ACfHJ8rTiTYYpTYx1jx7VYOtoE7JjBkfv8CKBPAonZ56ZOJCUSaGoVH65wr7ViTjJ5qsUvcM8EM6hZPXs66s6MMSVPcuNtIrymZMpR/a4FznPCvGgrWEFT10KLc1D1RuggNHhJxjpjl+xeymbd4lVvOGjTqiD1lQgKVvNeJneATWIRhmlB0tSUn6HA0unb2hF6xpqhr7yNff/eD6cCSSVDA+kkrzYMg+ycBFlq9FJFW1gm7MXhI+7ZVienbrSUqFjubQY+K6PGzRZqtBgN9oiS7o3mCDY78iLCHWq/OxegZXtU5lAIyB1WwKDRRfSNhuAQraQsR/NtQZcJ8ENWC9M3LjjqVpy0rghJf2pmLQ9z1YLgACanWuFAZ7sfMXFC6yPScsa0JzeOkg8X9o8+cSKlWkJwKCSKcwBIs7TVjgPxemFeiNQUSuESrNtaSowpBcoJAHsRfgyHeusE8clQUdoETS4vPjxESZFPbf5avq8phfQH0EkxdUhj63kJfniF83HzyZ4cczIaNYfmpQhjE3aY74giNNylSc//9dEbR9wlfy3MSOFIzWEP/9Roqgz41lObjNXH1r+58gWGEjDogzsKPkDZ/GPA8Qd96Xdq466mMgTMt7YtNudP9rmtuZ5LMTZqrH+Q8Mp5ll8si+VdEUXEKoLWDRLKOAc4hlaSacBBZ7G/H3Ls2jO55s0oEDq1O2AbXQNaXg9KrzeGKUQFaeAas19R6UsQnqvV9yWd8MotCoobCCkxCt+5NB7SrNvBTk5/TqJ5O4HUBBIXDes8guheQt+pYplRNU2sWaACP8a3dGBOgIAQJraYqsBZC7U5/kD5TCGlBKql32br7+UMWke2HwurwxkHzFX1R6UC15jOsQWxUJbdV3ZlAeVLkiwtGMcY+qiDxXBzTner2mhxxdHSKUUXzYPde+8NsNgaK0CZCjJZhmsKNaW7uCUUKeSkwZoZd35JxRaq4+JXX/I2t0xWl+4PQMGQtxF9LC4GajDJx6mLIVrSvdURxlpstZREQw7xzZnyS4x4XkQgKwyAYTrDCYbLqEH35jjpKjaiaU5SbJ0IfO59jMoHLl57crg4x+Lz6uq0NeJUgWeds+BpS3LE5tbaB1GGhsQ58snWwesmtzsMCv7cr85b5j+IxkGzZiiUK5HAMUBSfjFhNjfwPKdM5HkRFffXpMwh3997Kbo+ndeDu3ruqLc0icT4m39jZc7wvqwfdBUbVhNFRXPqsCvvfqym3E+DPU3NVZLSJekEQqHjA8RxxpR/hsCq718PyjCnq09nHfHu2zYNkshEZXJi2AL7YAEeHzi+qFn1B4UuRr5km4iF56SQOK7N7uR5f89rMW76HWoLHcW1f9Rx+HFQww0SfLDPnpckpXFce2qPi3uJa245ojHiZ6pOwtPuozRL5JAeDNkpfhIIUAZQBfiyTgT2/2Oba mldsa@test"
)

func TestParseKeepsKeysOfTypesXCryptoCannotRead(t *testing.T) {
	// Measured: alpine:3.25, ~fxuser/.ssh/authorized_keys with an ed25519 key,
	// an ML-DSA hybrid key behind options, and a truncated ed25519 key.
	// `ssh-keygen -lf` listed the first two and skipped the third.
	content := measuredUserEd25519 + "\n" +
		`from="192.0.2.0/24",command="echo hi" ` + measuredUserMLDSA + "\n" +
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGqa broken@test\n"

	res, err := Parse(strings.NewReader(content))
	require.NoError(t, err)
	require.Len(t, res.Entries, 2)
	assert.Equal(t, 1, res.Unreadable)

	ed := res.Entries[0]
	assert.Equal(t, int64(1), ed.Line)
	assert.Equal(t, "ssh-ed25519", ed.Type)
	assert.Equal(t, "ed@test", ed.Label)
	assert.Equal(t, int64(256), ed.Bits())
	assert.Equal(t, "SHA256:sCPCjj5OLk9ansvLNPQvURadmUSKNrQuy98Deh5SHPU", fingerprint(ed.Blob))

	mldsa := res.Entries[1]
	assert.Equal(t, int64(2), mldsa.Line)
	// golang.org/x/crypto/ssh reads this type from v0.61 on, so the entry
	// may come from either path; what it reports must not change.
	assert.Equal(t, "ssh-mldsa44-ed25519", mldsa.Type)
	assert.Equal(t, "mldsa@test", mldsa.Label)
	assert.Equal(t, []string{`from="192.0.2.0/24"`, `command="echo hi"`}, mldsa.Options)
	// ssh-keygen -lf printed 512 bits for it.
	assert.Equal(t, int64(512), mldsa.Bits())
	assert.Equal(t, "SHA256:zD8V7Av6Y8DMslW8EJl8lT1St1wp/0B+XjjB0kKlT+w", fingerprint(mldsa.Blob))
	assert.Equal(t, strings.Fields(measuredUserMLDSA)[1], mldsa.Base64Key())
}

func TestParseCountsUnreadableLines(t *testing.T) {
	// Synthetic: lines that hold no key; no target showed these.
	content := strings.Join([]string{
		"not a key",
		`command="echo hi"`,
		`no-pty ssh-ed25519 AAAA-not-base64`,
		measuredUserEd25519,
	}, "\n")
	res, err := Parse(strings.NewReader(content))
	require.NoError(t, err)
	assert.Equal(t, 3, res.Unreadable)
	require.Len(t, res.Entries, 1)
	assert.Equal(t, int64(4), res.Entries[0].Line)
}

func TestSplitOptions(t *testing.T) {
	// Synthetic: quoting cases of sshd's option syntax.
	tests := []struct {
		name    string
		line    string
		options []string
		rest    string
		ok      bool
	}{
		{"single", "no-pty ssh-x AAAA c", []string{"no-pty"}, "ssh-x AAAA c", true},
		{"comma and space inside quotes", `command="a, b",no-pty ssh-x AAAA`, []string{`command="a, b"`, "no-pty"}, "ssh-x AAAA", true},
		{"escaped quote", `command="say \"hi there\"" ssh-x AAAA`, []string{`command="say \"hi there\""`}, "ssh-x AAAA", true},
		{"tab separator", "no-pty\tssh-x AAAA", []string{"no-pty"}, "ssh-x AAAA", true},
		{"no key after options", `command="x"`, nil, "", false},
		{"unterminated quote", `command="x ssh-x AAAA`, nil, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options, rest, ok := splitOptions(tt.line)
			assert.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.options, options)
			assert.Equal(t, tt.rest, rest)
		})
	}
}

// fingerprint formats a key blob's SHA-256 fingerprint as ssh-keygen -l does.
func fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Measured: the ssh-dss host key from debian:bookworm (OpenSSH_9.2),
// 2026-12-03, that sshutil's tests use; ssh-keygen -lf reports 1024 bits.
// golang.org/x/crypto/ssh stopped parsing ssh-dss in v0.59.0, so the line is
// read without it; it must neither fail the file nor drop the keys around it.
const measuredDSA = "ssh-dss AAAAB3NzaC1kc3MAAACBAPuTleleKhXtqBRQruoculDZJO0bvfw1TDFxioOpVndudMTWetqIiFNscIwo5KNrO4bxiWXvoNV6qfB8tq3KuQGQ9AnXlHljeQ4I2p8GdlX2VuVUGjuFeTX/G05T0wReRo483KqkL9PgamUo5XBGdCCA58D9xJ/rSsCmzfCiZKi1AAAAFQCPRmVTFta7EncfwT7NA2+6SQjHSQAAAIBPsXodZypuNEeKu84/0QKCkzGYqUC3VMKeVs8fr4pgUcpeF1K1ju8ujyJDCeNDP1yIWCgYLx7YZfWWrVyLkxaJHA+psAoyeoRzHvi37XJN+L+3v8aQvqrF+Tjs/AsOTXMyxz0o6LUC+gkKSTcxa6iBmNTtkoxzeuPeO4JjkPsHRQAAAIEA2vNxW9jpeFQidwx31HsotmP5rZWP9tpEwiX16Ngub2zdZ2fCHp60HenkTA7dGVnkDcUb8grYdr1T5kwheV5GVHUbn8kiqV64Z2MJHHj2MYrEyjlFHcB5DJQudPOgr6TW3DZLb6uCoqiYjoq7wXY8Nt6wPufuFSD1wkTNvRdww3k="

func TestParseKeepsDSAKeys(t *testing.T) {
	content := longLineTestKey + " first\n" +
		`from="10.0.0.1" ` + measuredDSA + " legacy@host\n" +
		longLineTestKey + " last\n"

	res, err := Parse(strings.NewReader(content))
	require.NoError(t, err)
	require.Len(t, res.Entries, 3)
	assert.Equal(t, 0, res.Unreadable)

	dss := res.Entries[1]
	assert.Equal(t, int64(2), dss.Line)
	assert.Equal(t, "ssh-dss", dss.Type)
	assert.Equal(t, "legacy@host", dss.Label)
	assert.Equal(t, []string{`from="10.0.0.1"`}, dss.Options)
	assert.Equal(t, int64(1024), dss.Bits())
	assert.Equal(t, strings.Fields(measuredDSA)[1], dss.Base64Key())
	assert.Equal(t, "last", res.Entries[2].Label)
}
