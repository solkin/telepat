package node_test

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
)

// writeTestCountryMMDB writes a minimal, spec-compliant MaxMind DB v2 IPv4 country database
// mapping each /24 prefix (derived from the first 3 octets of ip) to its 2-letter ISO code.
// Zero external dependencies; verified directly by telepat-coord's maxminddb reader.
func writeTestCountryMMDB(path string, entries map[string]string) error {
	type trieNode struct {
		left  *trieNode
		right *trieNode
		val   string
	}
	root := &trieNode{}
	for ipStr, cc := range entries {
		ap, err := netip.ParseAddr(ipStr)
		if err != nil || !ap.Is4() {
			continue
		}
		b4 := ap.As4()
		cur := root
		// Insert /24 prefix (24 bits)
		for bit := 0; bit < 24; bit++ {
			b := (b4[bit/8] >> (7 - uint(bit%8))) & 1
			if b == 0 {
				if cur.left == nil {
					cur.left = &trieNode{}
				}
				cur = cur.left
			} else {
				if cur.right == nil {
					cur.right = &trieNode{}
				}
				cur = cur.right
			}
		}
		cur.val = cc
	}

	// Flatten internal nodes to assign sequential IDs.
	var nodes []*trieNode
	nodeIndex := make(map[*trieNode]uint32)
	var assign func(n *trieNode)
	assign = func(n *trieNode) {
		if n == nil || n.val != "" {
			return
		}
		nodeIndex[n] = uint32(len(nodes))
		nodes = append(nodes, n)
		assign(n.left)
		assign(n.right)
	}
	assign(root)
	if len(nodes) == 0 {
		nodes = append(nodes, &trieNode{})
	}
	nodeCount := uint32(len(nodes))

	// Encode data section: each unique country -> {"country":{"iso_code":"XX"}}
	var dataSec bytes.Buffer
	ccOffset := make(map[string]uint32)
	for _, cc := range entries {
		if _, ok := ccOffset[cc]; ok {
			continue
		}
		ccOffset[cc] = uint32(dataSec.Len())
		mmdbWriteMapHeader(&dataSec, 1)
		mmdbWriteString(&dataSec, "country")
		mmdbWriteMapHeader(&dataSec, 1)
		mmdbWriteString(&dataSec, "iso_code")
		mmdbWriteString(&dataSec, cc)
	}

	recordFor := func(child *trieNode) uint32 {
		if child == nil {
			return nodeCount // empty
		}
		if child.val != "" {
			return nodeCount + 16 + ccOffset[child.val]
		}
		return nodeIndex[child]
	}

	// Build 24-bit record search tree (6 bytes per node).
	var out bytes.Buffer
	var recBuf [6]byte
	for _, n := range nodes {
		l := recordFor(n.left)
		r := recordFor(n.right)
		recBuf[0] = byte(l >> 16)
		recBuf[1] = byte(l >> 8)
		recBuf[2] = byte(l)
		recBuf[3] = byte(r >> 16)
		recBuf[4] = byte(r >> 8)
		recBuf[5] = byte(r)
		out.Write(recBuf[:])
	}

	// 16-byte data section separator.
	out.Write(make([]byte, 16))
	// Data section.
	out.Write(dataSec.Bytes())
	// Metadata marker.
	out.WriteString("\xab\xcd\xefMaxMind.com")

	// Metadata map.
	mmdbWriteMapHeader(&out, 6)
	mmdbWriteString(&out, "node_count")
	mmdbWriteUint32(&out, nodeCount)
	mmdbWriteString(&out, "record_size")
	mmdbWriteUint16(&out, 24)
	mmdbWriteString(&out, "ip_version")
	mmdbWriteUint16(&out, 4)
	mmdbWriteString(&out, "database_type")
	mmdbWriteString(&out, "Telepat-Test-Country")
	mmdbWriteString(&out, "binary_format_major_version")
	mmdbWriteUint16(&out, 2)
	mmdbWriteString(&out, "binary_format_minor_version")
	mmdbWriteUint16(&out, 0)

	return os.WriteFile(path, out.Bytes(), 0644)
}

func mmdbWriteMapHeader(buf *bytes.Buffer, pairs int) {
	buf.WriteByte(byte((7 << 5) | (pairs & 0x1F)))
}

func mmdbWriteString(buf *bytes.Buffer, s string) {
	buf.WriteByte(byte((2 << 5) | (len(s) & 0x1F)))
	buf.WriteString(s)
}

func mmdbWriteUint16(buf *bytes.Buffer, v uint16) {
	if v == 0 {
		buf.WriteByte(byte(5 << 5))
		return
	}
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	if b[0] == 0 {
		buf.WriteByte(byte((5 << 5) | 1))
		buf.WriteByte(b[1])
		return
	}
	buf.WriteByte(byte((5 << 5) | 2))
	buf.Write(b[:])
}

func mmdbWriteUint32(buf *bytes.Buffer, v uint32) {
	if v == 0 {
		buf.WriteByte(byte(6 << 5))
		return
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	start := 0
	for start < 3 && b[start] == 0 {
		start++
	}
	n := 4 - start
	buf.WriteByte(byte((6 << 5) | n))
	buf.Write(b[start:])
}
