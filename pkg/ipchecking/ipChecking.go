// Package ipchecking wrapper over net/netip to compare both IP and CIRD.
package ipchecking

import (
	"fmt"
	"log"
	"net/netip"
	"strings"
	"time"
)

// IPViewed struct.
type IPViewed struct {
	Viewed time.Time
	Count  int
	Denied bool
}

// NetIP struct that holds an NetIP IP address, and a IP network.
// If the network is nil, the NetIP is a single IP.
type NetIP struct {
	Net  *netip.Prefix
	Addr netip.Addr
}

// ParseNetIPs Parse a slice string to extract the netip.
// Returns an error on the first IP that failed to parse.
func ParseNetIPs(iplist []string) (NetIPs, error) {
	rlist := make([]NetIP, 0, len(iplist))

	for _, v := range iplist {
		ip, err := ParseNetIP(v)
		if err != nil {
			return nil, fmt.Errorf("failed to parse %q: %w", v, err)
		}

		rlist = append(rlist, ip)
	}

	return rlist, nil
}

// ParseNetIP Parse a string to extract the netip.
func ParseNetIP(ip string) (NetIP, error) {
	tmpSubnet := strings.Split(ip, "/")
	if len(tmpSubnet) == 1 {
		tempIP, err := netip.ParseAddr(ip)
		if err != nil {
			return NetIP{}, fmt.Errorf("failed to parse %q: %s", ip, err.Error())
		}

		return NetIP{Addr: tempIP.Unmap()}, nil
	}

	ipNet, err := netip.ParsePrefix(ip)
	if err != nil {
		return NetIP{}, fmt.Errorf("failed to parse CIDR %q: %w", ip, err)
	}

	ipNet = unmapPrefix(ipNet)

	return NetIP{Net: &ipNet}, nil
}

// ipv4MappedBits is the length of the ::ffff:0:0/96 prefix that holds the
// IPv4-mapped IPv6 addresses.
const ipv4MappedBits = 96

// unmapPrefix converts an IPv4-mapped IPv6 prefix (e.g. ::ffff:10.0.0.0/104)
// to the IPv4 prefix it covers (e.g. 10.0.0.0/8). Other prefixes are returned
// as is.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if !p.Addr().Is4In6() || p.Bits() < ipv4MappedBits {
		return p
	}

	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-ipv4MappedBits).Masked()
}

// parseAddr parses an IP address, and converts an IPv4-mapped IPv6 address
// (e.g. ::ffff:10.1.2.3) to its IPv4 form, so that it matches IPv4 entries.
func parseAddr(ip string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("failed to parse IP: %w", err)
	}

	return addr.Unmap(), nil
}

// String convert IP struct to string.
func (ip NetIP) String() string {
	if ip.Net == nil {
		return ip.Addr.String()
	}

	return ip.Net.String()
}

// Contains Check is the IP is the same or in the same subnet.
func (ip NetIP) Contains(i string) bool {
	rip, err := parseAddr(i)
	if err != nil {
		log.Printf("%s is not a valid IP or IP/Net: %s", i, err.Error())

		return false
	}

	if ip.Net == nil {
		return ip.Addr == rip
	}

	return ip.Net.Contains(rip)
}

type NetIPs []NetIP

// Contains Check is the IP is the same or in the same subnet.
func (netIPs NetIPs) Contains(ip string) bool {
	rip, err := parseAddr(ip)
	if err != nil {
		log.Printf("failed to parse %q: %s", ip, err.Error())

		return false
	}

	return netIPs.ContainsAddr(rip)
}

// ContainsAddr checks if addr is one of the IPs or in one of the networks.
// An IPv4-mapped IPv6 address matches the IPv4 entries.
func (netIPs NetIPs) ContainsAddr(addr netip.Addr) bool {
	addr = addr.Unmap()

	for _, netIP := range netIPs {
		if netIP.Net == nil {
			if netIP.Addr == addr {
				return true
			}

			continue
		}

		if netIP.Net.Contains(addr) {
			return true
		}
	}

	return false
}
