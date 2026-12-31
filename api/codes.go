package api

// Standard Matrix error codes used by the Client-Server API.
const (
	CodeBadJSON               = "M_BAD_JSON"
	CodeForbidden             = "M_FORBIDDEN"
	CodeLimitExceeded         = "M_LIMIT_EXCEEDED"
	CodeMissingToken          = "M_MISSING_TOKEN"
	CodeNotFound              = "M_NOT_FOUND"
	CodeNotJSON               = "M_NOT_JSON"
	CodeResourceLimitExceeded = "M_RESOURCE_LIMIT_EXCEEDED"
	CodeUnknown               = "M_UNKNOWN"
	CodeUnknownDevice         = "M_UNKNOWN_DEVICE"
	CodeUnknownToken          = "M_UNKNOWN_TOKEN"
	CodeUnrecognized          = "M_UNRECOGNIZED"
	CodeUserLimitExceeded     = "M_USER_LIMIT_EXCEEDED"
	CodeUserLocked            = "M_USER_LOCKED"
	CodeUserSuspended         = "M_USER_SUSPENDED"
	CodeUnauthorized          = "M_UNAUTHORIZED"
	CodeUserDeactivated       = "M_USER_DEACTIVATED"
	CodeMissingParam          = "M_MISSING_PARAM"
	CodeInvalidParam          = "M_INVALID_PARAM"
	CodeTooLarge              = "M_TOO_LARGE"
)
