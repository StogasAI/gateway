// Package ingress decides whose turn it is when clients make the gateway work before anyone has paid
// for it.
package ingress

import "net/netip"

// Client is whom work counts for: the organization that has paid for a request of the client, or
// else the address from which it comes. A client behind a relay that many share has no address, and
// counts as one with all others that have none.
type Client struct {
	payer   string
	address netip.Addr
}

// Payer is an organization that has paid for a request on a connection or in a session of its own.
func Payer(organization string) Client { return Client{payer: organization} }

// Customer is whether the client is an organization that has paid. All others are strangers.
func (c Client) Customer() bool { return c.payer != "" }

// At is a client at an address. A subscriber holds at least an IPv6 /64, and could otherwise come
// from 2^64 addresses.
func At(address netip.Addr) Client {
	if address = address.Unmap(); address.Is6() {
		address = netip.PrefixFrom(address, 64).Masked().Addr()
	}
	return Client{address: address}
}

// Step is what the gateway does for a client. Its recent work counts for each step on its own,
// because others may share its address until someone has paid. Among clients with equal work, a
// later step comes first: it follows one that the gateway has already done for the client.
type Step uint8

const (
	// What clients send on a connection, and on one that has carried a request that someone paid for.
	message Step = iota
	paidMessage
	// What a stranger gets: the gateway's part of a TLS handshake, and answers.
	greeting
	answer
	// connection is to accept one, to read its first message and to exchange keys for it. They count
	// together, because whoever comes back is not new, however far it got.
	connection
	// The other key exchanges: those of the setup of an encrypted session, of its turns until someone
	// has paid for a request in it, and of its turns from then on.
	Setup
	FirstTurn
	Turn
	// Token is to check the signatures of a token that the gateway has not seen. It takes a place among
	// the key exchanges, because it is as much work as a small one.
	Token
)

type clientStep struct {
	Client
	Step
}
