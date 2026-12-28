// Package runtime provides process streams and cancellation for command code.
package runtime

import (
	"io"
	"os"
)

// Streams carries the three process streams without binding command code to OS streams.
type Streams struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// OSStreams is the production stream binding.
func OSStreams() Streams {
	return Streams{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
}
