package ssh

import (
	"bytes"
	"testing"
)

// @spec system-kensa-executor
// @ac AC-26
func TestKensaReadExactCatalog(t *testing.T) {
	t.Run("system-kensa-executor/AC-26", func(t *testing.T) {
		const variant = "kensa-read/v1:c613b70ff4deace37016c464802346158898215f072d7e2300b45844e77340ef"
		const command = "sysctl -n 'net.ipv4.ip_forward'"
		for _, kind := range []KensaReadKind{KensaScan, KensaPreview} {
			rule := ""
			if kind == KensaPreview {
				rule = "sysctl-net-ipv4-ip-forward"
			}
			for _, root := range []bool{false, true} {
				intent := KensaReadIntent{Kind: kind, RuleID: rule, Root: root}
				selection, limits, e := KensaReadSelection(intent, variant, []byte(command))
				if e != nil {
					t.Fatal("reviewed sysctl read refused", e)
				}
				if root {
					plain, e := productionPlainCatalog()
					if e != nil {
						t.Fatal(e)
					}
					entry, e := plain.lookup(selection, limits)
					if e != nil || entry.command != command {
						t.Fatal("wrong root entry", e)
					}
				} else {
					catalog, e := productionCatalog()
					if e != nil {
						t.Fatal(e)
					}
					entry, e := catalog.lookup(selection)
					if e != nil || entry.form != "shell" || entry.exit != "negative_as_data" || entry.script != command {
						t.Fatal("read requires exact shell marker", e)
					}
				}
				selection.InputCommand[0] = '!'
				clean, _, e := KensaReadSelection(intent, variant, []byte(command))
				if e != nil || !bytes.Equal(clean.InputCommand, []byte(command)) {
					t.Fatal("caller mutated compiled catalog", e)
				}
			}
		}
		for _, tc := range []struct {
			intent           KensaReadIntent
			variant, command string
		}{
			{KensaReadIntent{Kind: KensaScan}, "wrong", command},
			{KensaReadIntent{}, variant, command},
			{KensaReadIntent{Kind: KensaPreview, RuleID: "other-rule"}, variant, command},
			{KensaReadIntent{Kind: KensaScan, RuleID: "sysctl-net-ipv4-ip-forward"}, variant, command},
			{KensaReadIntent{Kind: KensaPreview, RuleID: "sysctl-net-ipv4-ip-forward"}, variant, "command -v authselect >/dev/null 2>&1"},
			{KensaReadIntent{Kind: KensaScan}, variant, "sysctl -w 'net.ipv4.ip_forward'=1"},
			{KensaReadIntent{Kind: KensaScan}, variant, command + " "},
		} {
			if _, _, e := KensaReadSelection(tc.intent, tc.variant, []byte(tc.command)); e == nil {
				t.Fatal("changed input, variant or intent admitted", tc)
			}
		}
	})
}
