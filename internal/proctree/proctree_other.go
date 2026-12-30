//go:build !linux && !darwin

package proctree

import "syscall"

func readAll() ([]*Proc, error) { return nil, ErrUnsupported }

func loadDetails(*Proc) {}

func current(int) (*Proc, error) { return nil, ErrUnsupported }

func signal(*Proc, syscall.Signal) error { return ErrUnsupported }

// ExePath returns "" on this platform.
func ExePath(int) string { return "" }
