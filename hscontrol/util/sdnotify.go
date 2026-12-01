package util

import (
	"fmt"
	"net"
	"os"
)

// SDNotify sends state, such as "READY=1", to the service manager at
// $NOTIFY_SOCKET, as sd_notify(3) does. Without one it does nothing.
func SDNotify(state string) error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}

	// A leading @ names a socket in the abstract namespace.
	if path[0] == '@' {
		path = "\x00" + path[1:]
	}

	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("connecting to NOTIFY_SOCKET: %w", err)
	}
	defer conn.Close()

	_, err = conn.Write([]byte(state))
	if err != nil {
		return fmt.Errorf("notifying systemd: %w", err)
	}

	return nil
}
