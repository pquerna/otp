package otp

import "testing"

func TestNewKeyFromURLEscapedColonAndZeroPeriod(t *testing.T) {
	key, err := NewKeyFromURL("otpauth://totp/Foo%3ABar:alice@example.com?secret=JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("unexpected error for percent-encoded colon issuer: %v", err)
	}
	if got, want := key.Issuer(), "Foo:Bar"; got != want {
		t.Fatalf("Issuer() = %q, want %q", got, want)
	}
	if got, want := key.AccountName(), "alice@example.com"; got != want {
		t.Fatalf("AccountName() = %q, want %q", got, want)
	}

	if _, err := NewKeyFromURL("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&period=0"); err == nil {
		t.Fatal("expected error for period=0, got nil")
	}
	if _, err := NewKeyFromURL("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&period=abc"); err == nil {
		t.Fatal("expected error for non-numeric period, got nil")
	}
}
