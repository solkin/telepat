package node

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"telepat/core/pkg/proxy"
)

// StartSOCKS5 starts a lightweight local SOCKS5 TCP proxy routed through the Node's Pool Manager.
// Useful for Linux/macOS CLI usage and rootless end-to-end integration tests.
func (n *Node) StartSOCKS5(listenAddr string) (string, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", err
	}
	n.metaMu.Lock()
	if n.socksLn != nil {
		_ = n.socksLn.Close()
	}
	n.socksLn = ln
	n.metaMu.Unlock()

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go n.handleSOCKS5Conn(conn)
		}
	}()
	return ln.Addr().String(), nil
}

// StopSOCKS5 stops the local SOCKS5 server if running.
func (n *Node) StopSOCKS5() {
	n.metaMu.Lock()
	ln := n.socksLn
	n.socksLn = nil
	n.metaMu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (n *Node) handleSOCKS5Conn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// 1. Greeting: [VER=5][NMETHODS][METHODS...]
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil { // No-Auth
		return
	}

	// 2. Request: [VER=5][CMD][RSV=0][ATYP][ADDR][PORT]
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	dst, err := readSOCKS5Addr(conn, req[3])
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	_ = conn.SetDeadline(time.Time{})

	dialCtx, cancel := context.WithTimeout(n.ctx, 8*time.Second)
	remote, err := n.poolMgr.DialTCP(dialCtx, dst)
	cancel()
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	// Success reply
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, conn)
		_ = remote.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(conn, remote)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func readSOCKS5Addr(r io.Reader, atyp byte) (proxy.TargetAddr, error) {
	var dst proxy.TargetAddr
	switch atyp {
	case 0x01: // IPv4
		var b [6]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return dst, err
		}
		var ip4 [4]byte
		copy(ip4[:], b[0:4])
		dst.IP = netip.AddrFrom4(ip4)
		dst.Port = binary.BigEndian.Uint16(b[4:6])
	case 0x03: // FQDN
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return dst, err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return dst, err
		}
		dst.Host = string(buf[:l[0]])
		dst.Port = binary.BigEndian.Uint16(buf[l[0]:])
	case 0x04: // IPv6
		var b [18]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return dst, err
		}
		var ip16 [16]byte
		copy(ip16[:], b[0:16])
		dst.IP = netip.AddrFrom16(ip16)
		dst.Port = binary.BigEndian.Uint16(b[16:18])
	default:
		return dst, errors.New("unsupported socks5 atyp")
	}
	return dst, nil
}
