package crypto_test

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/crypto/megolm"
	"github.com/IMetZach/matcha/id"
)

func TestMemoryStoreGroupSessions(t *testing.T) {
	ctx := context.Background()
	st := crypto.NewMemoryStore()
	out, err := megolm.NewOutboundSession()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := out.Pickle(nil)
	if err != nil {
		t.Fatal(err)
	}
	room := id.RoomID("!room:example.org")
	if err := st.SaveOutboundGroupSession(ctx, room, blob); err != nil {
		t.Fatal(err)
	}
	got, err := st.OutboundGroupSession(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("outbound pickle mismatch")
	}
	got[0] ^= 0xff
	again, err := st.OutboundGroupSession(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, blob) {
		t.Fatal("store must return a copy")
	}

	share, err := out.SessionKey()
	if err != nil {
		t.Fatal(err)
	}
	in, err := megolm.NewInboundSession(share)
	if err != nil {
		t.Fatal(err)
	}
	inBlob, err := in.Pickle(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveInboundGroupSession(ctx, room, in.ID(), inBlob); err != nil {
		t.Fatal(err)
	}
	loaded, err := st.InboundGroupSession(ctx, room, in.ID())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded, inBlob) {
		t.Fatal("inbound pickle mismatch")
	}
	all, err := st.InboundGroupSessions(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || !bytes.Equal(all[in.ID()], inBlob) {
		t.Fatalf("inbound map %#v", all)
	}
	if err := st.DeleteOutboundGroupSession(ctx, room); err != nil {
		t.Fatal(err)
	}
	gone, err := st.OutboundGroupSession(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if gone != nil {
		t.Fatal("deleted outbound still present")
	}
	if err := st.Clear(ctx); err != nil {
		t.Fatal(err)
	}
	loaded, err = st.InboundGroupSession(ctx, room, in.ID())
	if err != nil {
		t.Fatal(err)
	}
	if loaded != nil {
		t.Fatal("clear should drop inbound sessions")
	}
}

func TestFileStorePersistsGroupSessions(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x33}, 32)
	st, err := crypto.NewFileStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	out, err := megolm.NewOutboundSession()
	if err != nil {
		t.Fatal(err)
	}
	share, err := out.SessionKey()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := out.Encrypt([]byte("persist me"))
	if err != nil {
		t.Fatal(err)
	}
	outBlob, err := out.Pickle(key)
	if err != nil {
		t.Fatal(err)
	}
	in, err := megolm.NewInboundSession(share)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := in.Decrypt(msg); err != nil {
		t.Fatal(err)
	}
	inBlob, err := in.Pickle(key)
	if err != nil {
		t.Fatal(err)
	}
	room := id.RoomID("!secure:example.org")
	if err := st.SaveOutboundGroupSession(ctx, room, outBlob); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveInboundGroupSession(ctx, room, in.ID(), inBlob); err != nil {
		t.Fatal(err)
	}

	st2, err := crypto.NewFileStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	gotOut, err := st2.OutboundGroupSession(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	restoredOut, err := megolm.UnpickleOutbound(key, gotOut)
	if err != nil {
		t.Fatal(err)
	}
	if restoredOut.ID() != out.ID() || restoredOut.MessageIndex() != 1 {
		t.Fatal("outbound session did not survive reload")
	}
	gotIn, err := st2.InboundGroupSession(ctx, room, in.ID())
	if err != nil {
		t.Fatal(err)
	}
	restoredIn, err := megolm.UnpickleInbound(key, gotIn)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := restoredIn.Decrypt(msg); err != megolm.ErrReplay {
		t.Fatalf("replay after reload: %v", err)
	}

	if err := st2.Clear(ctx); err != nil {
		t.Fatal(err)
	}
	st3, err := crypto.NewFileStore(filepath.Join(dir), key)
	if err != nil {
		t.Fatal(err)
	}
	gotOut, err = st3.OutboundGroupSession(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if gotOut != nil {
		t.Fatal("clear should drop persisted outbound sessions")
	}
}
