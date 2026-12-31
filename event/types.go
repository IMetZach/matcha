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
)

// Membership values for m.room.member.
const (
	MembershipInvite = "invite"
	MembershipJoin   = "join"
	MembershipKnock  = "knock"
	MembershipLeave  = "leave"
	MembershipBan    = "ban"
)

// History visibility values.
const (
	HistoryInvited       = "invited"
	HistoryJoined        = "joined"
	HistoryShared        = "shared"
	HistoryWorldReadable = "world_readable"
)
