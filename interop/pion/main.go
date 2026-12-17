// Command pion checks batonlabs/turn against Pion's TURN client
// (github.com/pion/turn): a Binding request, then an allocation whose
// datagrams go to a UDP echo peer and back. Pion sends the first
// datagrams as Send indications and the rest over a channel, so both
// paths are covered. Exits non-zero if anything is missing.
//
//	go run . -server 127.0.0.1:3478 -secret change-me [-tcp]
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // TURN REST credentials are defined with HMAC-SHA1.
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net"
	"strconv"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

const datagrams = 50

func main() {
	server := flag.String("server", "127.0.0.1:3478", "TURN server address")
	secret := flag.String("secret", "", "TURN REST shared secret")
	useTCP := flag.Bool("tcp", false, "talk to the server over TCP instead of UDP")
	flag.Parse()
	if *secret == "" {
		log.Fatal("-secret is required")
	}

	if err := check(*server, *secret, *useTCP); err != nil {
		log.Fatalf("FAIL: %v", err)
	}
}

func check(server, secret string, useTCP bool) error {
	transport := "udp"
	if useTCP {
		transport = "tcp"
	}

	// The peer: echoes every datagram back to whoever sent it.
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer peer.Close()
	go echo(peer)

	var conn net.PacketConn
	if useTCP {
		tcp, err := net.Dial("tcp", server)
		if err != nil {
			return err
		}
		conn = turn.NewSTUNConn(tcp)
	} else {
		conn, err = net.ListenPacket("udp4", "0.0.0.0:0")
		if err != nil {
			return err
		}
	}
	defer conn.Close()

	username := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10) + ":pion-interop"
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(username))

	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: server,
		TURNServerAddr: server,
		Conn:           conn,
		Username:       username,
		Password:       base64.StdEncoding.EncodeToString(mac.Sum(nil)),
		Realm:          "batonlabs",
		LoggerFactory:  logging.NewDefaultLoggerFactory(),
	})
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.Listen(); err != nil {
		return err
	}

	mapped, err := client.SendBindingRequest()
	if err != nil {
		return fmt.Errorf("binding over %s: %w", transport, err)
	}
	log.Printf("binding over %s: mapped address %s", transport, mapped)

	relay, err := client.Allocate()
	if err != nil {
		return fmt.Errorf("allocate over %s: %w", transport, err)
	}
	defer relay.Close()
	log.Printf("allocate over %s: relayed address %s", transport, relay.LocalAddr())

	buf := make([]byte, 1500)
	for i := range datagrams {
		want := []byte(fmt.Sprintf("pion interop %d", i))
		if _, err := relay.WriteTo(want, peer.LocalAddr()); err != nil {
			return fmt.Errorf("datagram %d: send: %w", i, err)
		}
		if err := relay.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
		n, from, err := relay.ReadFrom(buf)
		if err != nil {
			return fmt.Errorf("datagram %d: no echo: %w", i, err)
		}
		if !bytes.Equal(buf[:n], want) || from.String() != peer.LocalAddr().String() {
			return fmt.Errorf("datagram %d: got %q from %s", i, buf[:n], from)
		}
	}
	log.Printf("PASS: %d datagrams relayed to a peer and back over %s", datagrams, transport)
	return nil
}

func echo(peer net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := peer.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = peer.WriteTo(buf[:n], from)
	}
}
