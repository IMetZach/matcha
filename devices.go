package matcha

import (
	"context"
	"fmt"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/id"
)

// Device is one of the local user's devices.
type Device = api.Device

// UIANeededError is returned when device deletion requires user-interactive
// authentication and the caller did not supply credentials that complete it.
type UIANeededError struct {
	Challenge *api.UIAChallenge
}

func (e *UIANeededError) Error() string {
	if e == nil || e.Challenge == nil {
		return "matcha: user-interactive authentication required"
	}
	return "matcha: user-interactive authentication required"
}

// OAuthDeviceDeleteError is returned when an OAuth session is asked to
// delete a device on the legacy UIA endpoint. OAuth clients must use the
// homeserver account-management URL instead.
type OAuthDeviceDeleteError struct {
	AccountManagementURL string
	DeviceID             id.DeviceID
}

func (e *OAuthDeviceDeleteError) Error() string {
	if e == nil {
		return "matcha: OAuth device deletion uses the account management URL"
	}
	if e.AccountManagementURL != "" {
		return "matcha: OAuth device deletion uses " + e.AccountManagementURL
	}
	return "matcha: OAuth device deletion uses the account management URL"
}

// ListDevices lists the local user's devices.
func (c *Client) ListDevices(ctx context.Context) ([]Device, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	list, err := c.api.ListDevices(c.sessionCtx(ctx))
	if err != nil {
		return nil, err
	}
	return list.Devices, nil
}

// RenameDevice sets a device display name.
func (c *Client) RenameDevice(ctx context.Context, deviceID id.DeviceID, displayName string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	return c.api.RenameDevice(c.sessionCtx(ctx), string(deviceID), displayName)
}

// DeleteDevice deletes a device. On the legacy API, a UIA challenge is
// completed with password when provided. OAuth sessions cannot use this
// endpoint.
func (c *Client) DeleteDevice(ctx context.Context, deviceID id.DeviceID, password string) error {
	return c.deleteDevices(ctx, []id.DeviceID{deviceID}, password, false)
}

// DeleteDevices deletes several devices with the same UIA rules as DeleteDevice.
func (c *Client) DeleteDevices(ctx context.Context, deviceIDs []id.DeviceID, password string) error {
	return c.deleteDevices(ctx, deviceIDs, password, true)
}

func (c *Client) deleteDevices(ctx context.Context, deviceIDs []id.DeviceID, password string, bulk bool) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	sess := c.Session()
	if sess.AuthAPI == AuthOAuth {
		url := ""
		c.mu.Lock()
		if c.meta != nil {
			url = c.meta.AccountManagementURI
		}
		c.mu.Unlock()
		var did id.DeviceID
		if len(deviceIDs) == 1 {
			did = deviceIDs[0]
		}
		return &OAuthDeviceDeleteError{AccountManagementURL: url, DeviceID: did}
	}
	ctx = c.sessionCtx(ctx)
	ids := make([]string, len(deviceIDs))
	for i, d := range deviceIDs {
		ids[i] = string(d)
	}

	try := func(auth *api.AuthDict) (*api.Response, error) {
		if bulk {
			return c.api.DeleteDevices(ctx, ids, auth)
		}
		return c.api.DeleteDevice(ctx, ids[0], auth)
	}

	resp, err := try(nil)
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
	user := string(sess.UserID)
	auth := api.PasswordAuth(user, password, ch.Session)
	resp, err = try(&auth)
	if err == nil {
		return nil
	}
	ch2, uiaErr := uiaFromError(resp, err)
	if uiaErr != nil {
		return err
	}
	return &UIANeededError{Challenge: ch2}
}

func uiaFromError(resp *api.Response, err error) (*api.UIAChallenge, error) {
	var ae *api.Error
	if !api.AsError(err, &ae) {
		return nil, err
	}
	body := ae.Extra
	status := ae.StatusCode
	if resp != nil {
		if len(resp.Body) > 0 {
			body = resp.Body
		}
		if resp.StatusCode != 0 {
			status = resp.StatusCode
		}
	}
	if status != 401 && ae.StatusCode != 401 {
		return nil, err
	}
	ch, perr := api.ParseUIAChallenge(status, body)
	if perr != nil {
		return nil, err
	}
	return ch, nil
}

// DeviceAccountManagementURL returns the OAuth account-management URL for
// deleting deviceID, when metadata is known.
func (c *Client) DeviceAccountManagementURL(deviceID id.DeviceID) string {
	c.mu.Lock()
	meta := c.meta
	c.mu.Unlock()
	if meta == nil || meta.AccountManagementURI == "" {
		return ""
	}
	return fmt.Sprintf("%s?action=org.matrix.device_delete&device_id=%s", meta.AccountManagementURI, deviceID)
}
