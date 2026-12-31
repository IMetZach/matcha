package matcha

import (
	"context"
	"fmt"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/id"
)

// TrustState is the local trust decision for a user or device.
type TrustState struct {
	CrossSigned     bool
	LocallyVerified bool
	MasterKey       string
	MasterChanged   bool
}

// Trusted reports whether the user or device is cross-signed or was verified locally.
func (t TrustState) Trusted() bool {
	return t.CrossSigned || t.LocallyVerified
}

func (c *Client) crossSigningKeys(ctx context.Context) (*crypto.CrossSigningKeys, error) {
	priv, err := c.crypto.CrossSigningPrivate(ctx)
	if err != nil {
		return nil, err
	}
	return crypto.CrossSigningFromPrivate(priv)
}

// BootstrapCrossSigning creates cross-signing keys if needed, uploads the
// public keys, and signs this device with the self-signing key.
// password completes User-Interactive Authentication when the homeserver asks.
func (c *Client) BootstrapCrossSigning(ctx context.Context, password string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	keys, err := c.crossSigningKeys(ctx)
	if err != nil {
		return err
	}
	if keys == nil {
		keys, err = crypto.GenerateCrossSigning()
		if err != nil {
			return err
		}
		if err := c.crypto.SaveCrossSigningPrivate(ctx, keys.Private()); err != nil {
			return err
		}
	}
	sess := c.Session()
	master, err := crypto.PublicCrossSigningObject(sess.UserID, crypto.UsageMaster, keys.Master, nil, "")
	if err != nil {
		return err
	}
	acct, err := c.Account(ctx)
	if err != nil {
		return err
	}
	master, err = crypto.AddSignature(master, sess.UserID, string(sess.DeviceID), acct.SigningKey())
	if err != nil {
		return err
	}
	self, err := crypto.PublicCrossSigningObject(sess.UserID, crypto.UsageSelfSigning, keys.SelfSigning, keys.Master, keys.Master.PublicBase64())
	if err != nil {
		return err
	}
	user, err := crypto.PublicCrossSigningObject(sess.UserID, crypto.UsageUserSigning, keys.UserSigning, keys.Master, keys.Master.PublicBase64())
	if err != nil {
		return err
	}
	if err := c.uploadDeviceSigning(ctx, api.DeviceSigningUploadRequest{
		MasterKey: master, SelfSigningKey: self, UserSigningKey: user,
	}, password); err != nil {
		return err
	}
	if err := c.crypto.MarkVerified(ctx, sess.UserID, keys.Master.PublicBase64()); err != nil {
		return err
	}
	if _, err := c.QueryKeys(ctx, map[id.UserID][]id.DeviceID{sess.UserID: nil}); err != nil {
		return err
	}
	return c.SignOwnDevice(ctx, sess.DeviceID)
}

func (c *Client) uploadDeviceSigning(ctx context.Context, req api.DeviceSigningUploadRequest, password string) error {
	resp, err := c.api.UploadDeviceSigningKeys(ctx, req)
	if err == nil {
		return nil
	}
	ch, uiaErr := uiaFromError(resp, err)
	if uiaErr != nil {
		return err
	}
	if password == "" {
		return &UIANeededError{Challenge: ch}
	}
	auth := api.PasswordAuth(string(c.Session().UserID), password, ch.Session)
	req.Auth = &auth
	resp, err = c.api.UploadDeviceSigningKeys(ctx, req)
	if err == nil {
		return nil
	}
	ch2, uiaErr := uiaFromError(resp, err)
	if uiaErr != nil {
		return err
	}
	return &UIANeededError{Challenge: ch2}
}

// SignOwnDevice signs one of this user's devices with the self-signing key
// and uploads the signature.
func (c *Client) SignOwnDevice(ctx context.Context, deviceID id.DeviceID) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	keys, err := c.crossSigningKeys(ctx)
	if err != nil {
		return err
	}
	if keys == nil {
		return fmt.Errorf("matcha: cross-signing keys are not available")
	}
	sess := c.Session()
	cached, err := c.crypto.DeviceKeys(ctx, sess.UserID)
	if err != nil {
		return err
	}
	dk, ok := cached[deviceID]
	if !ok || dk.Raw == nil {
		if _, err := c.QueryKeys(ctx, map[id.UserID][]id.DeviceID{sess.UserID: {deviceID}}); err != nil {
			return err
		}
		cached, err = c.crypto.DeviceKeys(ctx, sess.UserID)
		if err != nil {
			return err
		}
		dk, ok = cached[deviceID]
		if !ok || dk.Raw == nil {
			return fmt.Errorf("matcha: device keys for %s are missing", deviceID)
		}
	}
	signed, err := crypto.AddSignature(dk.Raw, sess.UserID, keys.SelfSigning.PublicBase64(), keys.SelfSigning)
	if err != nil {
		return err
	}
	body := map[string]map[string]any{
		string(sess.UserID): {string(deviceID): signed},
	}
	if err := c.api.UploadSignatures(ctx, body); err != nil {
		return err
	}
	if err := c.crypto.MarkVerified(ctx, sess.UserID, string(deviceID)); err != nil {
		return err
	}
	_, err = c.QueryKeys(ctx, map[id.UserID][]id.DeviceID{sess.UserID: nil})
	return err
}

// SignUser signs another user's master key with this user's user-signing key.
func (c *Client) SignUser(ctx context.Context, userID id.UserID) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	keys, err := c.crossSigningKeys(ctx)
	if err != nil {
		return err
	}
	if keys == nil {
		return fmt.Errorf("matcha: cross-signing keys are not available")
	}
	set, err := c.crypto.CrossSigningPublic(ctx, userID)
	if err != nil {
		return err
	}
	if set.Master == nil || set.Master.Raw == nil {
		if _, err := c.QueryKeys(ctx, map[id.UserID][]id.DeviceID{userID: nil}); err != nil {
			return err
		}
		set, err = c.crypto.CrossSigningPublic(ctx, userID)
		if err != nil {
			return err
		}
	}
	if set.Master == nil || set.Master.Raw == nil {
		return fmt.Errorf("matcha: master key for %s is missing", userID)
	}
	if set.MasterChanged {
		return fmt.Errorf("matcha: master key for %s changed", userID)
	}
	sess := c.Session()
	signed, err := crypto.AddSignature(set.Master.Raw, sess.UserID, keys.UserSigning.PublicBase64(), keys.UserSigning)
	if err != nil {
		return err
	}
	body := map[string]map[string]any{
		string(userID): {set.Master.PublicKey: signed},
	}
	if err := c.api.UploadSignatures(ctx, body); err != nil {
		return err
	}
	if err := c.crypto.MarkVerified(ctx, userID, set.Master.PublicKey); err != nil {
		return err
	}
	_, err = c.QueryKeys(ctx, map[id.UserID][]id.DeviceID{userID: nil})
	return err
}

// UserTrust returns the trust state of userID from cached cross-signing keys.
func (c *Client) UserTrust(ctx context.Context, userID id.UserID) (TrustState, error) {
	if err := c.requireSession(); err != nil {
		return TrustState{}, err
	}
	ctx = c.sessionCtx(ctx)
	set, err := c.crypto.CrossSigningPublic(ctx, userID)
	if err != nil {
		return TrustState{}, err
	}
	out := TrustState{MasterChanged: set.MasterChanged}
	if set.Master != nil {
		out.MasterKey = set.Master.PublicKey
	}
	local, err := c.crypto.Verified(ctx, userID, out.MasterKey)
	if err != nil {
		return TrustState{}, err
	}
	out.LocallyVerified = local && out.MasterKey != ""
	sess := c.Session()
	if userID == sess.UserID {
		priv, err := c.crypto.CrossSigningPrivate(ctx)
		if err != nil {
			return TrustState{}, err
		}
		keys, err := crypto.CrossSigningFromPrivate(priv)
		if err != nil {
			return TrustState{}, err
		}
		if keys != nil && set.Master != nil && keys.Master.PublicBase64() == set.Master.PublicKey {
			out.CrossSigned = true
			out.LocallyVerified = true
		}
		return out, nil
	}
	own, err := c.crypto.CrossSigningPublic(ctx, sess.UserID)
	if err != nil {
		return TrustState{}, err
	}
	if own.UserSigning != nil && crypto.MasterSignedBy(set.Master, sess.UserID, own.UserSigning.PublicKey) {
		out.CrossSigned = true
	}
	return out, nil
}

// DeviceTrust returns the trust state of one device.
func (c *Client) DeviceTrust(ctx context.Context, userID id.UserID, deviceID id.DeviceID) (TrustState, error) {
	userTrust, err := c.UserTrust(ctx, userID)
	if err != nil {
		return TrustState{}, err
	}
	ctx = c.sessionCtx(ctx)
	cached, err := c.crypto.DeviceKeys(ctx, userID)
	if err != nil {
		return TrustState{}, err
	}
	set, err := c.crypto.CrossSigningPublic(ctx, userID)
	if err != nil {
		return TrustState{}, err
	}
	dk := cached[deviceID]
	out := userTrust
	out.CrossSigned = userTrust.CrossSigned && crypto.DeviceCrossSigned(dk, set.SelfSigning, set.Master)
	local, err := c.crypto.Verified(ctx, userID, string(deviceID))
	if err != nil {
		return TrustState{}, err
	}
	out.LocallyVerified = local
	return out, nil
}

func (c *Client) saveCrossSigningFromQuery(ctx context.Context, userID id.UserID, resp *api.KeysQueryResponse) error {
	user := string(userID)
	set := crypto.CrossSigningSet{}
	var masterPub string
	if raw := resp.MasterKeys[user]; len(raw) > 0 {
		key, err := crypto.ParseCrossSigningKey(raw, userID, crypto.UsageMaster, "")
		if err != nil {
			return err
		}
		set.Master = key
		masterPub = key.PublicKey
	}
	if raw := resp.SelfSigningKeys[user]; len(raw) > 0 {
		key, err := crypto.ParseCrossSigningKey(raw, userID, crypto.UsageSelfSigning, masterPub)
		if err != nil {
			c.log().Debug("skipping self-signing key", "user", user, "err", err)
		} else {
			set.SelfSigning = key
		}
	}
	if userID == c.Session().UserID {
		if raw := resp.UserSigningKeys[user]; len(raw) > 0 {
			key, err := crypto.ParseCrossSigningKey(raw, userID, crypto.UsageUserSigning, masterPub)
			if err != nil {
				c.log().Debug("skipping user-signing key", "user", user, "err", err)
			} else {
				set.UserSigning = key
			}
		}
	}
	if set.Master == nil && set.SelfSigning == nil && set.UserSigning == nil {
		return nil
	}
	return c.crypto.SaveCrossSigningPublic(ctx, userID, set)
}

func (c *Client) noteSASVerified(ctx context.Context, verificationID string) error {
	v := c.verifications().Get(verificationID)
	if v == nil {
		return nil
	}
	snap := v.Snapshot()
	if snap.SAS == nil || !snap.SAS.Verified {
		return nil
	}
	if err := c.crypto.MarkVerified(ctx, snap.OtherUser, string(snap.OtherDevice)); err != nil {
		return err
	}
	set, err := c.crypto.CrossSigningPublic(ctx, snap.OtherUser)
	if err != nil {
		return err
	}
	if set.Master != nil {
		if err := c.crypto.MarkVerified(ctx, snap.OtherUser, set.Master.PublicKey); err != nil {
			return err
		}
	}
	keys, err := c.crossSigningKeys(ctx)
	if err != nil || keys == nil {
		return err
	}
	if snap.OtherUser == c.Session().UserID {
		return c.SignOwnDevice(ctx, snap.OtherDevice)
	}
	if set.Master != nil {
		return c.SignUser(ctx, snap.OtherUser)
	}
	return nil
}
