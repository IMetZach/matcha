package api

import (
	"context"
	"net/http"
)

// Device is one registered device.
type Device struct {
	DeviceID    string `json:"device_id"`
	DisplayName string `json:"display_name,omitempty"`
	LastSeenIP  string `json:"last_seen_ip,omitempty"`
	LastSeenTS  int64  `json:"last_seen_ts,omitempty"`
}

// DeviceList is GET /devices.
type DeviceList struct {
	Devices []Device `json:"devices"`
}

// DeleteDeviceRequest is the body of DELETE /devices/{deviceId} and
// POST /delete_devices.
type DeleteDeviceRequest struct {
	Auth    *AuthDict `json:"auth,omitempty"`
	Devices []string  `json:"devices,omitempty"`
}

// ListDevices fetches GET /_matrix/client/v3/devices.
func (c *Client) ListDevices(ctx context.Context) (*DeviceList, error) {
	var out DeviceList
	if err := c.GetJSON(ctx, "/_matrix/client/v3/devices", true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetDevice fetches one device.
func (c *Client) GetDevice(ctx context.Context, deviceID string) (*Device, error) {
	var out Device
	if err := c.GetJSON(ctx, "/_matrix/client/v3/devices/"+deviceID, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RenameDevice sets a device display name.
func (c *Client) RenameDevice(ctx context.Context, deviceID, displayName string) error {
	return c.PutJSON(ctx, "/_matrix/client/v3/devices/"+deviceID, true, map[string]string{
		"display_name": displayName,
	}, nil)
}

// DeleteDevice deletes one device. A 401 UIA challenge is returned as a
// Matrix error whose Extra body can be parsed with ParseUIAChallenge.
func (c *Client) DeleteDevice(ctx context.Context, deviceID string, auth *AuthDict) (*Response, error) {
	req := DeleteDeviceRequest{Auth: auth}
	return c.Do(ctx, Request{
		Method: http.MethodDelete,
		Path:   "/_matrix/client/v3/devices/" + deviceID,
		Auth:   true,
		Body:   req,
	})
}

// DeleteDevices deletes several devices.
func (c *Client) DeleteDevices(ctx context.Context, devices []string, auth *AuthDict) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   "/_matrix/client/v3/delete_devices",
		Auth:   true,
		Body:   DeleteDeviceRequest{Auth: auth, Devices: devices},
	})
}
