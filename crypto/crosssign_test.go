package crypto

import (
	"encoding/json"
	"testing"

	"github.com/IMetZach/matcha/id"
)

func TestCrossSigningChain(t *testing.T) {
	keys, err := GenerateCrossSigning()
	if err != nil {
		t.Fatal(err)
	}
	user := id.UserID("@alice:example.org")
	masterObj, err := PublicCrossSigningObject(user, UsageMaster, keys.Master, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	selfObj, err := PublicCrossSigningObject(user, UsageSelfSigning, keys.SelfSigning, keys.Master, keys.Master.PublicBase64())
	if err != nil {
		t.Fatal(err)
	}
	masterRaw, _ := json.Marshal(masterObj)
	selfRaw, _ := json.Marshal(selfObj)
	master, err := ParseCrossSigningKey(masterRaw, user, UsageMaster, "")
	if err != nil {
		t.Fatal(err)
	}
	self, err := ParseCrossSigningKey(selfRaw, user, UsageSelfSigning, master.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	acct, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	devObj, err := acct.DeviceKeysJSON(string(user), "ALICE")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := AddSignature(devObj, user, keys.SelfSigning.PublicBase64(), keys.SelfSigning)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(signed)
	dev, err := ParseDeviceKeys(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !DeviceCrossSigned(dev, self, master) {
		t.Fatal("device should be cross-signed")
	}
	dev.Signatures[string(user)][KeyAlgEd25519+":"+keys.SelfSigning.PublicBase64()] = "AAAA"
	if DeviceCrossSigned(dev, self, master) {
		t.Fatal("bad signature must fail")
	}
}

func TestCrossSigningRejectsBadMasterSignature(t *testing.T) {
	keys, err := GenerateCrossSigning()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	user := id.UserID("@alice:example.org")
	selfObj, err := PublicCrossSigningObject(user, UsageSelfSigning, keys.SelfSigning, other, other.PublicBase64())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(selfObj)
	if _, err := ParseCrossSigningKey(raw, user, UsageSelfSigning, keys.Master.PublicBase64()); err == nil {
		t.Fatal("expected signature failure")
	}
}
