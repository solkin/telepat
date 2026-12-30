package proxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// RFC-0001 §6 wire constants.
const (
	ProtoVer byte = 1

	CmdTCP       byte = 0x01
	CmdUDPStream byte = 0x02

	ATypIPv4 byte = 0x01
	ATypFQDN byte = 0x03
	ATypIPv6 byte = 0x04

	StatusOK            byte = 0x00
	StatusDestForbidden byte = 0x01
	StatusQuotaExceeded byte = 0x02
	StatusUnreachable   byte = 0x03
	StatusTimeout       byte = 0x04
	StatusDraining      byte = 0x05

	// Control Stream frame types (Stream 0).
	CtrlHelloCaps  byte = 0x01
	CtrlPing       byte = 0x02
	CtrlPong       byte = 0x03
	CtrlDrain      byte = 0x04
	CtrlDNSReq     byte = 0x05
	CtrlDNSResp    byte = 0x06
	CtrlModeSwitch byte = 0x07

	ModeStandby byte = 0x00
	ModeActive  byte = 0x01

	// DRAIN reasons per RFC-0001 §9.2.
	DrainUserOff    byte = 0x10
	DrainLowBattery byte = 0x11
	DrainNetPolicy  byte = 0x12
	DrainForeignVPN byte = 0x13
	DrainShutdown   byte = 0x14
	DrainPublicOff  byte = 0x15

	MaxDatagramPayload = 1320
)

// TargetAddr represents an L4 destination (IPv4, IPv6, or FQDN) + port.
type TargetAddr struct {
	Host string
	IP   netip.Addr
	Port uint16
}

func (a TargetAddr) String() string {
	if a.IP.IsValid() {
		return netip.AddrPortFrom(a.IP.Unmap(), a.Port).String()
	}
	return fmt.Sprintf("%s:%d", a.Host, a.Port)
}

// WriteControlFrame writes [type:1B][len:2B BE][payload] to w.
func WriteControlFrame(w io.Writer, frameType byte, payload []byte) error {
	if len(payload) > 65535 {
		return errors.New("control frame too large")
	}
	var hdr [3]byte
	hdr[0] = frameType
	binary.BigEndian.PutUint16(hdr[1:3], uint16(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

// ReadControlFrame reads [type:1B][len:2B BE][payload] from r.
func ReadControlFrame(r io.Reader) (byte, []byte, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint16(hdr[1:3])
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], payload, nil
}

// EncodeStreamHeader encodes [ver:1][cmd:1][atyp:1][addr][port:2B BE].
func EncodeStreamHeader(cmd byte, dst TargetAddr) ([]byte, error) {
	addrBytes, err := encodeTargetAddr(dst)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 2+len(addrBytes))
	out = append(out, ProtoVer, cmd)
	out = append(out, addrBytes...)
	return out, nil
}

// ReadStreamHeader decodes [ver:1][cmd:1][atyp:1][addr][port:2B BE] from r.
func ReadStreamHeader(r io.Reader) (cmd byte, dst TargetAddr, err error) {
	var prefix [3]byte
	if _, err = io.ReadFull(r, prefix[:]); err != nil {
		return 0, TargetAddr{}, err
	}
	if prefix[0] != ProtoVer {
		return 0, TargetAddr{}, fmt.Errorf("unsupported proxy version %d", prefix[0])
	}
	cmd = prefix[1]
	atyp := prefix[2]
	dst, err = readTargetAddrBody(r, atyp)
	return cmd, dst, err
}

// EncodeUDPDatagram encodes [flow_id:4B BE][atyp:1][addr][port:2B BE][payload].
func EncodeUDPDatagram(flowID uint32, dst TargetAddr, payload []byte) ([]byte, error) {
	addrBytes, err := encodeTargetAddr(dst)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4+len(addrBytes)+len(payload))
	binary.BigEndian.PutUint32(out[0:4], flowID)
	copy(out[4:], addrBytes)
	copy(out[4+len(addrBytes):], payload)
	return out, nil
}

// DecodeUDPDatagram parses [flow_id:4B BE][atyp:1][addr][port:2B BE][payload].
func DecodeUDPDatagram(raw []byte) (flowID uint32, dst TargetAddr, payload []byte, err error) {
	if len(raw) < 11 {
		return 0, TargetAddr{}, nil, errors.New("udp datagram too short")
	}
	flowID = binary.BigEndian.Uint32(raw[0:4])
	atyp := raw[4]
	pos := 5
	switch atyp {
	case ATypIPv4:
		if len(raw) < pos+4+2 {
			return 0, TargetAddr{}, nil, errors.New("short ipv4 datagram")
		}
		var b4 [4]byte
		copy(b4[:], raw[pos:pos+4])
		dst.IP = netip.AddrFrom4(b4)
		pos += 4
	case ATypIPv6:
		if len(raw) < pos+16+2 {
			return 0, TargetAddr{}, nil, errors.New("short ipv6 datagram")
		}
		var b16 [16]byte
		copy(b16[:], raw[pos:pos+16])
		dst.IP = netip.AddrFrom16(b16)
		pos += 16
	case ATypFQDN:
		if len(raw) < pos+1 {
			return 0, TargetAddr{}, nil, errors.New("short fqdn datagram")
		}
		l := int(raw[pos])
		pos++
		if len(raw) < pos+l+2 {
			return 0, TargetAddr{}, nil, errors.New("short fqdn body")
		}
		dst.Host = string(raw[pos : pos+l])
		pos += l
	default:
		return 0, TargetAddr{}, nil, fmt.Errorf("invalid atyp 0x%02x", atyp)
	}
	dst.Port = binary.BigEndian.Uint16(raw[pos : pos+2])
	pos += 2
	return flowID, dst, raw[pos:], nil
}

func encodeTargetAddr(dst TargetAddr) ([]byte, error) {
	if dst.IP.IsValid() {
		ip := dst.IP.Unmap()
		if ip.Is4() {
			b4 := ip.As4()
			out := make([]byte, 1+4+2)
			out[0] = ATypIPv4
			copy(out[1:5], b4[:])
			binary.BigEndian.PutUint16(out[5:7], dst.Port)
			return out, nil
		}
		b16 := ip.As16()
		out := make([]byte, 1+16+2)
		out[0] = ATypIPv6
		copy(out[1:17], b16[:])
		binary.BigEndian.PutUint16(out[17:19], dst.Port)
		return out, nil
	}
	if len(dst.Host) == 0 || len(dst.Host) > 255 {
		return nil, errors.New("invalid fqdn length")
	}
	out := make([]byte, 1+1+len(dst.Host)+2)
	out[0] = ATypFQDN
	out[1] = byte(len(dst.Host))
	copy(out[2:2+len(dst.Host)], dst.Host)
	binary.BigEndian.PutUint16(out[2+len(dst.Host):], dst.Port)
	return out, nil
}

func readTargetAddrBody(r io.Reader, atyp byte) (TargetAddr, error) {
	var dst TargetAddr
	switch atyp {
	case ATypIPv4:
		var b [6]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return dst, err
		}
		var ip4 [4]byte
		copy(ip4[:], b[0:4])
		dst.IP = netip.AddrFrom4(ip4)
		dst.Port = binary.BigEndian.Uint16(b[4:6])
	case ATypIPv6:
		var b [18]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return dst, err
		}
		var ip16 [16]byte
		copy(ip16[:], b[0:16])
		dst.IP = netip.AddrFrom16(ip16)
		dst.Port = binary.BigEndian.Uint16(b[16:18])
	case ATypFQDN:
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
	default:
		return dst, fmt.Errorf("invalid atyp 0x%02x", atyp)
	}
	return dst, nil
}
