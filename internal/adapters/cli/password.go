package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

func readPassword(stdin *os.File, stderr io.Writer, confirmation bool) (string, error) {
	fd := int(stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(stderr, "Password: ")
		first, err := term.ReadPassword(fd)
		fmt.Fprintln(stderr)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}

		password := string(first)
		if !confirmation {
			return password, nil
		}

		fmt.Fprint(stderr, "Confirm password: ")
		second, err := term.ReadPassword(fd)
		fmt.Fprintln(stderr)
		if err != nil {
			return "", fmt.Errorf("read password confirmation: %w", err)
		}
		if password != string(second) {
			return "", fmt.Errorf("passwords do not match")
		}
		return password, nil
	}

	reader := bufio.NewReader(io.LimitReader(stdin, 4096))
	line, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}

	password := strings.TrimRight(line, "\r\n")
	if password == "" {
		return "", fmt.Errorf("empty password from stdin")
	}
	return password, nil
}
