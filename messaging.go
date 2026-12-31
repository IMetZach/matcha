package matcha

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
	"github.com/IMetZach/matcha/media"
)

// Message is an m.room.message payload. Body is required. Media msgtypes
// use URL for unencrypted mxc:// files, or File and ThumbnailFile for
// encrypted attachments.
type Message struct {
	MsgType       string
	Body          string
	Format        string
	FormattedBody string
	Mentions      *event.Mentions
	URL           string
	File          *media.EncryptedFile
	ThumbnailFile *media.EncryptedFile
	Info          json.RawMessage
	Filename      string
	GeoURI        string
	TxnID         string
}

// ThreadOptions configures SendThread.
type ThreadOptions struct {
	// ReplyTo is the event this message replies to inside the thread.
	// Empty replies to the thread root and sets is_falling_back so
	// unthreaded clients still see a reply chain.
	ReplyTo id.EventID
}

// SendEvent sends a message event with a transaction ID. An empty txnID
// generates one. The same txn ID is reused if the HTTP client retries.
func (c *Client) SendEvent(ctx context.Context, roomID id.RoomID, eventType, txnID string, content any) (id.EventID, error) {
	if err := c.requireSession(); err != nil {
		return "", err
	}
	if txnID == "" {
		txnID = c.txn.Next()
	}
	ctx = c.sessionCtx(ctx)
	eventType, content, err := c.maybeEncryptSend(ctx, roomID, eventType, content)
	if err != nil {
		return "", err
	}
	resp, err := c.api.SendEvent(ctx, string(roomID), eventType, txnID, content)
	if err != nil {
		return "", err
	}
	eid, err := id.ParseEventID(resp.EventID)
	if err != nil {
		return "", fmt.Errorf("matcha: send event_id: %w", err)
	}
	return eid, nil
}

// SendMessage sends an m.room.message.
func (c *Client) SendMessage(ctx context.Context, roomID id.RoomID, msg Message) (id.EventID, error) {
	content, err := messageContent(msg, nil)
	if err != nil {
		return "", err
	}
	return c.SendEvent(ctx, roomID, event.TypeMessage, msg.TxnID, content)
}

// Reply sends a rich reply to eventID. mentionSender adds the original
// sender to m.mentions when that event is in the store.
func (c *Client) Reply(ctx context.Context, roomID id.RoomID, eventID id.EventID, msg Message, mentionSender bool) (id.EventID, error) {
	rel := &event.RelatesTo{InReplyTo: &event.InReplyTo{EventID: string(eventID)}}
	if mentionSender {
		c.maybeMentionSender(ctx, roomID, eventID, &msg)
	}
	content, err := messageContent(msg, rel)
	if err != nil {
		return "", err
	}
	return c.SendEvent(ctx, roomID, event.TypeMessage, msg.TxnID, content)
}

// Edit sends an m.replace of eventID. The fallback body is prefixed with
// "* " as the spec example shows. The original event's type is preserved
// as m.room.message.
func (c *Client) Edit(ctx context.Context, roomID id.RoomID, eventID id.EventID, msg Message) (id.EventID, error) {
	newContent, err := messageContent(msg, nil)
	if err != nil {
		return "", err
	}
	fallback := msg
	if fallback.Body != "" && (fallback.Body[0] != '*' || len(fallback.Body) < 2 || fallback.Body[1] != ' ') {
		fallback.Body = "* " + fallback.Body
	}
	rel := &event.RelatesTo{RelType: event.RelReplace, EventID: string(eventID)}
	content, err := messageContent(fallback, rel)
	if err != nil {
		return "", err
	}
	content["m.new_content"] = newContent
	return c.SendEvent(ctx, roomID, event.TypeMessage, msg.TxnID, content)
}

// React sends an m.reaction annotation. key is usually an emoji.
func (c *Client) React(ctx context.Context, roomID id.RoomID, eventID id.EventID, key string) (id.EventID, error) {
	if key == "" {
		return "", fmt.Errorf("matcha: reaction key required")
	}
	content := map[string]any{
		"m.relates_to": event.RelatesTo{
			RelType: event.RelAnnotation,
			EventID: string(eventID),
			Key:     key,
		},
	}
	return c.SendEvent(ctx, roomID, event.TypeReaction, "", content)
}

// SendThread sends msg into the thread rooted at rootID.
func (c *Client) SendThread(ctx context.Context, roomID id.RoomID, rootID id.EventID, msg Message, opts ThreadOptions) (id.EventID, error) {
	replyTo := opts.ReplyTo
	if replyTo == "" {
		replyTo = rootID
	}
	rel := &event.RelatesTo{
		RelType:       event.RelThread,
		EventID:       string(rootID),
		InReplyTo:     &event.InReplyTo{EventID: string(replyTo)},
		IsFallingBack: opts.ReplyTo == "",
	}
	if opts.ReplyTo != "" {
		rel.IsFallingBack = false
	}
	content, err := messageContent(msg, rel)
	if err != nil {
		return "", err
	}
	return c.SendEvent(ctx, roomID, event.TypeMessage, msg.TxnID, content)
}

// SendReference sends eventType with an m.reference relation to eventID.
func (c *Client) SendReference(ctx context.Context, roomID id.RoomID, eventID id.EventID, eventType string, content map[string]any) (id.EventID, error) {
	if content == nil {
		content = map[string]any{}
	}
	content["m.relates_to"] = event.RelatesTo{
		RelType: event.RelReference,
		EventID: string(eventID),
	}
	if eventType == "" {
		eventType = event.TypeMessage
	}
	return c.SendEvent(ctx, roomID, eventType, "", content)
}

// Relations lists child events of eventID.
func (c *Client) Relations(ctx context.Context, roomID id.RoomID, eventID id.EventID, relType, eventType string, req api.RelationsRequest) (*api.RelationsResponse, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	return c.api.Relations(c.sessionCtx(ctx), string(roomID), string(eventID), relType, eventType, req)
}

// Threads lists thread roots in a room.
func (c *Client) Threads(ctx context.Context, roomID id.RoomID, req api.ThreadsRequest) (*api.RelationsResponse, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	return c.api.Threads(c.sessionCtx(ctx), string(roomID), req)
}

func messageContent(msg Message, rel *event.RelatesTo) (map[string]any, error) {
	if msg.Body == "" {
		return nil, fmt.Errorf("matcha: message body required")
	}
	msgtype := msg.MsgType
	if msgtype == "" {
		msgtype = event.MsgText
	}
	content := map[string]any{
		"msgtype": msgtype,
		"body":    msg.Body,
	}
	if msg.FormattedBody != "" {
		format := msg.Format
		if format == "" {
			format = event.HTMLFormat
		}
		content["format"] = format
		content["formatted_body"] = msg.FormattedBody
	}
	if msg.Mentions != nil {
		content["m.mentions"] = msg.Mentions
	} else {
		// Empty m.mentions avoids legacy body-based mention push rules.
		content["m.mentions"] = event.Mentions{}
	}
	if msg.File != nil {
		content["file"] = msg.File
	} else if msg.URL != "" {
		content["url"] = msg.URL
	}
	if len(msg.Info) > 0 || msg.ThumbnailFile != nil {
		info := map[string]any{}
		if len(msg.Info) > 0 {
			if err := json.Unmarshal(msg.Info, &info); err != nil {
				return nil, fmt.Errorf("matcha: message info: %w", err)
			}
		}
		if msg.ThumbnailFile != nil {
			info["thumbnail_file"] = msg.ThumbnailFile
		}
		content["info"] = info
	}
	if msg.Filename != "" {
		content["filename"] = msg.Filename
	}
	if msg.GeoURI != "" {
		content["geo_uri"] = msg.GeoURI
	}
	if rel != nil {
		content["m.relates_to"] = rel
	}
	return content, nil
}

func (c *Client) maybeMentionSender(ctx context.Context, roomID id.RoomID, eventID id.EventID, msg *Message) {
	ev, err := c.store.Event(c.sessionCtx(ctx), roomID, eventID)
	if err != nil || ev == nil || ev.Sender == "" {
		return
	}
	self := string(c.Session().UserID)
	if ev.Sender == self {
		return
	}
	if msg.Mentions == nil {
		msg.Mentions = &event.Mentions{}
	}
	for _, u := range msg.Mentions.UserIDs {
		if u == ev.Sender {
			return
		}
	}
	msg.Mentions.UserIDs = append(msg.Mentions.UserIDs, ev.Sender)
}
