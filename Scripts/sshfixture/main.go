// Test-only SSH peer over ProxyCommand pipes. No network listener, shell or OS login.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "SSH fixture rejected the test connection")
		os.Exit(1)
	}
}

func run() error {
	hostBytes, err := os.ReadFile("fixture_host")
	if err != nil {
		return err
	}
	host, err := ssh.ParsePrivateKey(hostBytes)
	if err != nil {
		return err
	}
	public, err := os.ReadFile("test.pub")
	if err != nil {
		return err
	}
	want, _, _, _, err := ssh.ParseAuthorizedKey(public)
	if err != nil {
		return err
	}
	invalid := errors.New("unexpected request")
	config := &ssh.ServerConfig{
		MaxAuthTries: 2,
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() != "fixture" || !bytes.Equal(want.Marshal(), k.Marshal()) {
				return nil, invalid
			}
			return &ssh.Permissions{}, nil
		},
	}
	config.AddHostKey(host)

	server, transport := net.Pipe()
	defer server.Close()
	defer transport.Close()
	if err := server.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return err
	}
	go func() { _, _ = io.Copy(transport, os.Stdin); transport.Close() }()
	go func() { _, _ = io.Copy(os.Stdout, transport); transport.Close() }()
	conn, channels, requests, err := ssh.NewServerConn(server, config)
	if err != nil {
		return err
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	session, ok := <-channels
	if !ok || session.ChannelType() != "session" {
		return invalid
	}
	channel, events, err := session.Accept()
	if err != nil {
		return err
	}
	for request := range events {
		var message struct{ Command string }
		if request.Type != "exec" || ssh.Unmarshal(request.Payload, &message) != nil || message.Command != "check" {
			_ = request.Reply(false, nil)
			continue
		}
		if err := request.Reply(true, nil); err != nil {
			return err
		}
		if _, err := io.WriteString(channel, "kcssh-verified\n"); err != nil {
			return err
		}
		if _, err := channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0})); err != nil {
			return err
		}
		if err := channel.Close(); err != nil {
			return err
		}
		// Keep the output pipe alive until the client has acknowledged completion.
		_ = conn.Wait()
		return nil
	}
	return invalid
}
