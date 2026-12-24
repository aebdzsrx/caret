//go:build !windows

package term

func enableANSIColors() {}

func EnableLineEditing() func() { return func() {} }
