package matcha

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/crypto/olm"
	"github.com/IMetZach/matcha/id"
)

const defaultOneTimeKeyTarget = 50

// Account returns the local Olm account, creating one if needed.
func (c *Client) Account(ctx context.Context) (*crypto.Account, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	acct, err := c.crypto.Account(ctx)
	if err != nil {
		return nil, err
	}
	if acct != nil {
		return acct, nil
	}
	acct, err = crypto.NewAccount()
	if err != nil {
		return nil, err
	}
	if err := c.persistAccount(ctx, acct); err != nil {
		return nil, err
	}
	return acct, nil
}

func (c *Client) persistAccount(ctx context.Context, acct *crypto.Account) error {
	return c.crypto.SaveAccount(ctx, acct)
}

// UploadDeviceKeys uploads identity keys for the current device.
func (c *Client) UploadDeviceKeys(ctx context.Context) error {
	_, err := c.uploadKeys(ctx, true, 0, false)
	return err
}

// UploadKeys uploads identity keys if needed, replenishes one-time keys up
// to the target count, and rotates the fallback key when asked.
func (c *Client) UploadKeys(ctx context.Context) (*api.KeysUploadResponse, error) {
	return c.uploadKeys(ctx, false, defaultOneTimeKeyTarget, true)
}

func (c *Client) uploadKeys(ctx context.Context, identityOnly bool, otkTarget int, fallback bool) (*api.KeysUploadResponse, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	acct, err := c.Account(ctx)
	if err != nil {
		return nil, err
	}
	sess := c.Session()
	req := api.KeysUploadRequest{}
	deviceKeys, err := acct.DeviceKeysJSON(string(sess.UserID), string(sess.DeviceID))
	if err != nil {
		return nil, err
	}
	req.DeviceKeys = deviceKeys
	if !identityOnly {
		have := len(acct.OneTimeKeys())
		// Unpublished keys plus whatever the caller already published.
		if otkTarget > have {
			if err := acct.GenerateOneTimeKeys(otkTarget - have); err != nil {
				return nil, err
			}
		}
		otks := acct.OneTimeKeys()
		if len(otks) > 0 {
			req.OneTimeKeys = map[string]any{}
			for _, k := range otks {
				obj, err := acct.SignedOneTimeKeyJSON(string(sess.UserID), string(sess.DeviceID), k)
				if err != nil {
					return nil, err
				}
				req.OneTimeKeys[crypto.KeyAlgSignedCurve25519+":"+k.ID] = obj
			}
		}
		if fallback {
			if _, ok := acct.FallbackKey(); !ok {
				if err := acct.GenerateFallbackKey(); err != nil {
					return nil, err
				}
			}
			if fb, ok := acct.FallbackKey(); ok {
				obj, err := acct.SignedOneTimeKeyJSON(string(sess.UserID), string(sess.DeviceID), fb)
				if err != nil {
					return nil, err
				}
				req.FallbackKeys = map[string]any{
					crypto.KeyAlgSignedCurve25519 + ":" + fb.ID: obj,
				}
			}
		}
	}
	resp, err := c.api.UploadKeys(ctx, req)
	if err != nil {
		return nil, err
	}
	acct.MarkKeysAsPublished()
	if err := c.persistAccount(ctx, acct); err != nil {
		return nil, err
	}
	return resp, nil
}

// QueryKeys downloads and verifies device keys for the given users. An empty
// device list for a user requests every device.
func (c *Client) QueryKeys(ctx context.Context, users map[id.UserID][]id.DeviceID) (map[id.UserID]map[id.DeviceID]crypto.DeviceKeys, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	req := api.KeysQueryRequest{DeviceKeys: map[string][]string{}}
	for user, devices := range users {
		ids := make([]string, 0, len(devices))
		for _, d := range devices {
			ids = append(ids, string(d))
		}
		req.DeviceKeys[string(user)] = ids
		_ = c.crypto.TrackDeviceList(ctx, user)
	}
	resp, err := c.api.QueryKeys(ctx, req)
	if err != nil {
		return nil, err
	}
	out := map[id.UserID]map[id.DeviceID]crypto.DeviceKeys{}
	for userStr, devices := range resp.DeviceKeys {
		userID, err := id.ParseUserID(userStr)
		if err != nil {
			return nil, fmt.Errorf("matcha: keys/query user: %w", err)
		}
		parsed := map[id.DeviceID]crypto.DeviceKeys{}
		for devStr, raw := range devices {
			dk, err := crypto.ParseDeviceKeys(raw)
			if err != nil {
				c.log().Debug("skipping device keys with bad signature", "user", userStr, "device", devStr, "err", err)
				continue
			}
			if string(dk.UserID) != userStr || string(dk.DeviceID) != devStr {
				continue
			}
			parsed[id.DeviceID(devStr)] = dk
		}
		if err := c.crypto.SaveDeviceKeys(ctx, userID, parsed); err != nil {
			return nil, err
		}
		if err := c.saveCrossSigningFromQuery(ctx, userID, resp); err != nil {
			return nil, err
		}
		out[userID] = parsed
	}
	for userStr := range resp.MasterKeys {
		userID, err := id.ParseUserID(userStr)
		if err != nil {
			continue
		}
		if _, ok := out[userID]; ok {
			continue
		}
		if err := c.saveCrossSigningFromQuery(ctx, userID, resp); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ClaimedKey is one claimed one-time or fallback key.
type ClaimedKey struct {
	UserID   id.UserID
	DeviceID id.DeviceID
	KeyID    string
	Public   []byte
	Fallback bool
}

// ClaimKeys claims a signed_curve25519 key for each listed device.
func (c *Client) ClaimKeys(ctx context.Context, devices map[id.UserID][]id.DeviceID) ([]ClaimedKey, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	req := api.KeysClaimRequest{OneTimeKeys: map[string]map[string]string{}}
	for user, list := range devices {
		m := map[string]string{}
		for _, d := range list {
			m[string(d)] = crypto.KeyAlgSignedCurve25519
		}
		req.OneTimeKeys[string(user)] = m
	}
	resp, err := c.api.ClaimKeys(ctx, req)
	if err != nil {
		return nil, err
	}
	var out []ClaimedKey
	for userStr, byDev := range resp.OneTimeKeys {
		cached, _ := c.crypto.DeviceKeys(ctx, id.UserID(userStr))
		for devStr, keys := range byDev {
			ed := ""
			if cached != nil {
				ed = cached[id.DeviceID(devStr)].Ed25519
			}
			if ed == "" {
				q, err := c.QueryKeys(ctx, map[id.UserID][]id.DeviceID{id.UserID(userStr): {id.DeviceID(devStr)}})
				if err != nil {
					return nil, err
				}
				ed = q[id.UserID(userStr)][id.DeviceID(devStr)].Ed25519
			}
			for keyID, raw := range keys {
				var decoded any
				if err := json.Unmarshal(raw, &decoded); err != nil {
					return nil, fmt.Errorf("matcha: claim key JSON: %w", err)
				}
				pub, fallback, err := crypto.ParseSignedCurve25519(userStr, devStr, ed, decoded)
				if err != nil {
					return nil, err
				}
				idPart := keyID
				if i := len(crypto.KeyAlgSignedCurve25519) + 1; len(keyID) > i {
					idPart = keyID[i:]
				}
				out = append(out, ClaimedKey{
					UserID:   id.UserID(userStr),
					DeviceID: id.DeviceID(devStr),
					KeyID:    idPart,
					Public:   pub,
					Fallback: fallback,
				})
			}
		}
	}
	return out, nil
}

// KeyChanges lists users whose device identity keys changed between from and to.
func (c *Client) KeyChanges(ctx context.Context, from, to string) (*api.KeysChangesResponse, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	return c.api.KeyChanges(c.sessionCtx(ctx), from, to)
}

func (c *Client) clearCrypto() {
	if c.crypto != nil {
		_ = c.crypto.Clear(context.Background())
	}
	c.sessionMu.Lock()
	c.sessions = map[string][]*olm.Session{}
	c.sessionsLoaded = map[string]bool{}
	c.sessionMu.Unlock()
	c.clearMegolm()
	c.mu.Lock()
	c.verify = crypto.NewVerificationManager()
	c.mu.Unlock()
	c.secretMu.Lock()
	c.secretKey = nil
	c.secretKeyID = ""
	c.secrets = map[string]string{}
	c.secretRequests = map[string]secretRequest{}
	c.secretMu.Unlock()
}

func (c *Client) applyDeviceLists(ctx context.Context, lists api.DeviceLists) error {
	for _, u := range lists.Changed {
		uid, err := id.ParseUserID(u)
		if err != nil {
			continue
		}
		if err := c.crypto.MarkDeviceListOutdated(ctx, uid); err != nil {
			return err
		}
	}
	for _, u := range lists.Left {
		uid, err := id.ParseUserID(u)
		if err != nil {
			continue
		}
		if err := c.crypto.UntrackDeviceList(ctx, uid); err != nil {
			return err
		}
	}
	return nil
}
