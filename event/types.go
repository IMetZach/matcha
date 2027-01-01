package event

// Common room and account-data event types used by Phase 02.
const (
	TypeCreate            = "m.room.create"
	TypeMember            = "m.room.member"
	TypeJoinRules         = "m.room.join_rules"
	TypePowerLevels       = "m.room.power_levels"
	TypeName              = "m.room.name"
	TypeTopic             = "m.room.topic"
	TypeAvatar            = "m.room.avatar"
	TypeCanonicalAlias    = "m.room.canonical_alias"
	TypeEncryption        = "m.room.encryption"
	TypeTombstone         = "m.room.tombstone"
	TypeHistoryVisibility = "m.room.history_visibility"
	TypeDirect            = "m.direct"
	TypeMessage           = "m.room.message"
	TypeReaction          = "m.reaction"
	TypeRedaction         = "m.room.redaction"
	TypeReceipt           = "m.receipt"
	TypeTyping            = "m.typing"
	TypeFullyRead         = "m.fully_read"
	TypeMarkedUnread      = "m.marked_unread"
	TypeRoomEncrypted     = "m.room.encrypted"
	TypeDummy             = "m.dummy"
	TypeRoomKey           = "m.room_key"
	TypeRoomKeyRequest    = "m.room_key_request"
	TypeForwardedRoomKey  = "m.forwarded_room_key"
	TypeRoomKeyWithheld   = "m.room_key.withheld"

	// Key verification framework event types (to-device, and in-room
	// except the request, which is an m.room.message).
	TypeKeyVerificationRequest = "m.key.verification.request"
	TypeKeyVerificationReady   = "m.key.verification.ready"
	TypeKeyVerificationStart   = "m.key.verification.start"
	TypeKeyVerificationCancel  = "m.key.verification.cancel"
	TypeKeyVerificationDone    = "m.key.verification.done"
	TypeKeyVerificationAccept  = "m.key.verification.accept"
	TypeKeyVerificationKey     = "m.key.verification.key"
	TypeKeyVerificationMAC     = "m.key.verification.mac"
	TypeSecretRequest          = "m.secret.request"
	TypeSecretSend             = "m.secret.send"
)

// Message msgtypes used by in-room key verification.
const (
	MsgKeyVerificationRequest = "m.key.verification.request"
)

// Message msgtypes used by instant messaging.
const (
	MsgText     = "m.text"
	MsgEmote    = "m.emote"
	MsgNotice   = "m.notice"
	MsgImage    = "m.image"
	MsgFile     = "m.file"
	MsgAudio    = "m.audio"
	MsgVideo    = "m.video"
	MsgLocation = "m.location"
)

// Relation types. Rich replies use m.in_reply_to and omit rel_type.
const (
	RelReplace    = "m.replace"
	RelAnnotation = "m.annotation"
	RelThread     = "m.thread"
	RelReference  = "m.reference"
)

// HTMLFormat is the only formatted_body format the spec currently defines.
const HTMLFormat = "org.matrix.custom.html"

// Receipt types.
const (
	ReceiptRead        = "m.read"
	ReceiptReadPrivate = "m.read.private"
)

// Membership values for m.room.member.
const (
	MembershipInvite = "invite"
	MembershipJoin   = "join"
	MembershipKnock  = "knock"
	MembershipLeave  = "leave"
	MembershipBan    = "ban"
)

// Join rule values for m.room.join_rules.
const (
	JoinRulePublic          = "public"
	JoinRuleInvite          = "invite"
	JoinRuleKnock           = "knock"
	JoinRuleRestricted      = "restricted"
	JoinRuleKnockRestricted = "knock_restricted"
	JoinRulePrivate         = "private"
)

// AllowRoomMembership is the restricted-join allow condition type.
const AllowRoomMembership = "m.room_membership"

// History visibility values.
const (
	HistoryInvited       = "invited"
	HistoryJoined        = "joined"
	HistoryShared        = "shared"
	HistoryWorldReadable = "world_readable"
)
