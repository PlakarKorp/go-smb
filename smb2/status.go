/*
 * Copyright (c) 2026 Gilles Chehade <gilles@poolp.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package smb2

import "fmt"

// Status is an NTSTATUS value, MS-ERREF 2.3.
type Status uint32

// Error makes a non-success Status usable as an error.
func (s Status) Error() string {
	if name, ok := statusNames[s]; ok {
		return name
	}
	return fmt.Sprintf("NTSTATUS 0x%08x", uint32(s))
}

// IsError reports whether s has the error severity bits.
func (s Status) IsError() bool { return uint32(s)>>30 == 3 }

// NTSTATUS values used by SMB2.
const (
	StatusSuccess                      Status = 0x00000000
	StatusPending                      Status = 0x00000103
	StatusNotifyCleanup                Status = 0x0000010B
	StatusNotifyEnumDir                Status = 0x0000010C
	StatusBufferOverflow               Status = 0x80000005
	StatusNoMoreFiles                  Status = 0x80000006
	StatusStoppedOnSymlink             Status = 0x8000002D
	StatusUnsuccessful                 Status = 0xC0000001
	StatusNotImplemented               Status = 0xC0000002
	StatusInvalidInfoClass             Status = 0xC0000003
	StatusInfoLengthMismatch           Status = 0xC0000004
	StatusInvalidHandle                Status = 0xC0000008
	StatusInvalidParameter             Status = 0xC000000D
	StatusNoSuchDevice                 Status = 0xC000000E
	StatusNoSuchFile                   Status = 0xC000000F
	StatusInvalidDeviceRequest         Status = 0xC0000010
	StatusEndOfFile                    Status = 0xC0000011
	StatusMoreProcessingRequired       Status = 0xC0000016
	StatusNoMemory                     Status = 0xC0000017
	StatusAccessDenied                 Status = 0xC0000022
	StatusBufferTooSmall               Status = 0xC0000023
	StatusObjectTypeMismatch           Status = 0xC0000024
	StatusObjectNameInvalid            Status = 0xC0000033
	StatusObjectNameNotFound           Status = 0xC0000034
	StatusObjectNameCollision          Status = 0xC0000035
	StatusObjectPathInvalid            Status = 0xC0000039
	StatusObjectPathNotFound           Status = 0xC000003A
	StatusObjectPathSyntaxBad          Status = 0xC000003B
	StatusDataError                    Status = 0xC000003E
	StatusSharingViolation             Status = 0xC0000043
	StatusEaTooLarge                   Status = 0xC0000050
	StatusNonexistentEaEntry           Status = 0xC0000051
	StatusNoEasOnFile                  Status = 0xC0000052
	StatusEaCorruptError               Status = 0xC0000053
	StatusFileLockConflict             Status = 0xC0000054
	StatusLockNotGranted               Status = 0xC0000055
	StatusDeletePending                Status = 0xC0000056
	StatusPrivilegeNotHeld             Status = 0xC0000061
	StatusWrongPassword                Status = 0xC000006A
	StatusLogonFailure                 Status = 0xC000006D
	StatusAccountRestriction           Status = 0xC000006E
	StatusPasswordExpired              Status = 0xC0000071
	StatusAccountDisabled              Status = 0xC0000072
	StatusRangeNotLocked               Status = 0xC000007E
	StatusDiskFull                     Status = 0xC000007F
	StatusInsufficientResources        Status = 0xC000009A
	StatusFileIsADirectory             Status = 0xC00000BA
	StatusNotSupported                 Status = 0xC00000BB
	StatusNetworkNameDeleted           Status = 0xC00000C9
	StatusBadNetworkName               Status = 0xC00000CC
	StatusRequestNotAccepted           Status = 0xC00000D0
	StatusRequestOutOfSequence         Status = 0xC000042A
	StatusPipeNotAvailable             Status = 0xC00000AC
	StatusInvalidPipeState             Status = 0xC00000AD
	StatusPipeBusy                     Status = 0xC00000AE
	StatusPipeDisconnected             Status = 0xC00000B0
	StatusPipeClosing                  Status = 0xC00000B1
	StatusPipeBroken                   Status = 0xC000014B
	StatusIOTimeout                    Status = 0xC00000B5
	StatusFileClosed                   Status = 0xC0000128
	StatusInternalError                Status = 0xC00000E5
	StatusDirectoryNotEmpty            Status = 0xC0000101
	StatusNotADirectory                Status = 0xC0000103
	StatusCancelled                    Status = 0xC0000120
	StatusCannotDelete                 Status = 0xC0000121
	StatusUserSessionDeleted           Status = 0xC0000203
	StatusNetworkSessionExpired        Status = 0xC000035C
	StatusInvalidDeviceState           Status = 0xC0000184
	StatusNotFound                     Status = 0xC0000225
	StatusPathNotCovered               Status = 0xC0000257
	StatusNotAReparsePoint             Status = 0xC0000275
	StatusIOReparseTagNotHandled       Status = 0xC0000279
	StatusDuplicateObjectID            Status = 0xC000022A
	StatusFileNotAvailable             Status = 0xC0000467
	StatusSMBBadClusterDialect         Status = 0xC05D0001
	StatusHashNotPresent               Status = 0xC000A100
	StatusFsDriverRequired             Status = 0xC000019C
	StatusInvalidLockRange             Status = 0xC00001A1
	StatusTooManyOpenedFiles           Status = 0xC000011F
	StatusMediaWriteProtected          Status = 0xC00000A2
	StatusNoSuchLogonSession           Status = 0xC000005F
	StatusUserMappedFile               Status = 0xC0000243
	StatusFileRenamed                  Status = 0xC00000D5
	StatusBadImpersonationLevel        Status = 0xC00000A5
	StatusInvalidSecurityDescr         Status = 0xC0000079
	StatusSMBNoPreauthIntegrityHash    Status = 0xC05D0002
	StatusServerUnavailable            Status = 0xC0000466
	StatusInvalidNetworkResponse       Status = 0xC00000C3
	StatusNetworkAccessDenied          Status = 0xC00000CA
	StatusOplockNotGranted             Status = 0xC00000E2
	StatusInvalidOplockProtocol        Status = 0xC00000E3
	StatusInvalidViewSize              Status = 0xC000001F
	StatusPipeEmpty                    Status = 0xC00000D9
	StatusReparsePointNotResolved      Status = 0xC0000280
	StatusIllegalCharacter             Status = 0xC0000161
	StatusInvalidLevel                 Status = 0xC0000148
	StatusFileDeleted                  Status = 0xC0000123
	StatusNameTooLong                  Status = 0xC0000106
	StatusNoSuchUser                   Status = 0xC0000064
	StatusTimeDifferenceAtDC           Status = 0xC0000133
	StatusQuotaExceeded                Status = 0xC0000044
	StatusEncryptionFailed             Status = 0xC000028A
	StatusDecryptionFailed             Status = 0xC000028B
	StatusAccessViolation              Status = 0xC0000005
	StatusSecurityStreamIsInconsistent Status = 0xC00001A0
)

var statusNames = map[Status]string{
	StatusSuccess:                      "STATUS_SUCCESS",
	StatusPending:                      "STATUS_PENDING",
	StatusNotifyCleanup:                "STATUS_NOTIFY_CLEANUP",
	StatusNotifyEnumDir:                "STATUS_NOTIFY_ENUM_DIR",
	StatusBufferOverflow:               "STATUS_BUFFER_OVERFLOW",
	StatusNoMoreFiles:                  "STATUS_NO_MORE_FILES",
	StatusStoppedOnSymlink:             "STATUS_STOPPED_ON_SYMLINK",
	StatusUnsuccessful:                 "STATUS_UNSUCCESSFUL",
	StatusNotImplemented:               "STATUS_NOT_IMPLEMENTED",
	StatusInvalidInfoClass:             "STATUS_INVALID_INFO_CLASS",
	StatusInfoLengthMismatch:           "STATUS_INFO_LENGTH_MISMATCH",
	StatusInvalidHandle:                "STATUS_INVALID_HANDLE",
	StatusInvalidParameter:             "STATUS_INVALID_PARAMETER",
	StatusNoSuchDevice:                 "STATUS_NO_SUCH_DEVICE",
	StatusNoSuchFile:                   "STATUS_NO_SUCH_FILE",
	StatusInvalidDeviceRequest:         "STATUS_INVALID_DEVICE_REQUEST",
	StatusEndOfFile:                    "STATUS_END_OF_FILE",
	StatusMoreProcessingRequired:       "STATUS_MORE_PROCESSING_REQUIRED",
	StatusNoMemory:                     "STATUS_NO_MEMORY",
	StatusAccessDenied:                 "STATUS_ACCESS_DENIED",
	StatusBufferTooSmall:               "STATUS_BUFFER_TOO_SMALL",
	StatusObjectTypeMismatch:           "STATUS_OBJECT_TYPE_MISMATCH",
	StatusObjectNameInvalid:            "STATUS_OBJECT_NAME_INVALID",
	StatusObjectNameNotFound:           "STATUS_OBJECT_NAME_NOT_FOUND",
	StatusObjectNameCollision:          "STATUS_OBJECT_NAME_COLLISION",
	StatusObjectPathInvalid:            "STATUS_OBJECT_PATH_INVALID",
	StatusObjectPathNotFound:           "STATUS_OBJECT_PATH_NOT_FOUND",
	StatusObjectPathSyntaxBad:          "STATUS_OBJECT_PATH_SYNTAX_BAD",
	StatusDataError:                    "STATUS_DATA_ERROR",
	StatusSharingViolation:             "STATUS_SHARING_VIOLATION",
	StatusEaTooLarge:                   "STATUS_EA_TOO_LARGE",
	StatusNonexistentEaEntry:           "STATUS_NONEXISTENT_EA_ENTRY",
	StatusNoEasOnFile:                  "STATUS_NO_EAS_ON_FILE",
	StatusEaCorruptError:               "STATUS_EA_CORRUPT_ERROR",
	StatusFileLockConflict:             "STATUS_FILE_LOCK_CONFLICT",
	StatusLockNotGranted:               "STATUS_LOCK_NOT_GRANTED",
	StatusDeletePending:                "STATUS_DELETE_PENDING",
	StatusPrivilegeNotHeld:             "STATUS_PRIVILEGE_NOT_HELD",
	StatusWrongPassword:                "STATUS_WRONG_PASSWORD",
	StatusLogonFailure:                 "STATUS_LOGON_FAILURE",
	StatusAccountRestriction:           "STATUS_ACCOUNT_RESTRICTION",
	StatusPasswordExpired:              "STATUS_PASSWORD_EXPIRED",
	StatusAccountDisabled:              "STATUS_ACCOUNT_DISABLED",
	StatusRangeNotLocked:               "STATUS_RANGE_NOT_LOCKED",
	StatusDiskFull:                     "STATUS_DISK_FULL",
	StatusInsufficientResources:        "STATUS_INSUFFICIENT_RESOURCES",
	StatusFileIsADirectory:             "STATUS_FILE_IS_A_DIRECTORY",
	StatusNotSupported:                 "STATUS_NOT_SUPPORTED",
	StatusNetworkNameDeleted:           "STATUS_NETWORK_NAME_DELETED",
	StatusBadNetworkName:               "STATUS_BAD_NETWORK_NAME",
	StatusRequestNotAccepted:           "STATUS_REQUEST_NOT_ACCEPTED",
	StatusRequestOutOfSequence:         "STATUS_REQUEST_OUT_OF_SEQUENCE",
	StatusPipeNotAvailable:             "STATUS_PIPE_NOT_AVAILABLE",
	StatusInvalidPipeState:             "STATUS_INVALID_PIPE_STATE",
	StatusPipeBusy:                     "STATUS_PIPE_BUSY",
	StatusPipeDisconnected:             "STATUS_PIPE_DISCONNECTED",
	StatusPipeClosing:                  "STATUS_PIPE_CLOSING",
	StatusPipeBroken:                   "STATUS_PIPE_BROKEN",
	StatusIOTimeout:                    "STATUS_IO_TIMEOUT",
	StatusFileClosed:                   "STATUS_FILE_CLOSED",
	StatusInternalError:                "STATUS_INTERNAL_ERROR",
	StatusDirectoryNotEmpty:            "STATUS_DIRECTORY_NOT_EMPTY",
	StatusNotADirectory:                "STATUS_NOT_A_DIRECTORY",
	StatusCancelled:                    "STATUS_CANCELLED",
	StatusCannotDelete:                 "STATUS_CANNOT_DELETE",
	StatusUserSessionDeleted:           "STATUS_USER_SESSION_DELETED",
	StatusNetworkSessionExpired:        "STATUS_NETWORK_SESSION_EXPIRED",
	StatusInvalidDeviceState:           "STATUS_INVALID_DEVICE_STATE",
	StatusNotFound:                     "STATUS_NOT_FOUND",
	StatusPathNotCovered:               "STATUS_PATH_NOT_COVERED",
	StatusNotAReparsePoint:             "STATUS_NOT_A_REPARSE_POINT",
	StatusIOReparseTagNotHandled:       "STATUS_IO_REPARSE_TAG_NOT_HANDLED",
	StatusDuplicateObjectID:            "STATUS_DUPLICATE_OBJECTID",
	StatusFileNotAvailable:             "STATUS_FILE_NOT_AVAILABLE",
	StatusSMBBadClusterDialect:         "STATUS_SMB_BAD_CLUSTER_DIALECT",
	StatusHashNotPresent:               "STATUS_HASH_NOT_PRESENT",
	StatusFsDriverRequired:             "STATUS_FS_DRIVER_REQUIRED",
	StatusInvalidLockRange:             "STATUS_INVALID_LOCK_RANGE",
	StatusTooManyOpenedFiles:           "STATUS_TOO_MANY_OPENED_FILES",
	StatusMediaWriteProtected:          "STATUS_MEDIA_WRITE_PROTECTED",
	StatusNoSuchLogonSession:           "STATUS_NO_SUCH_LOGON_SESSION",
	StatusUserMappedFile:               "STATUS_USER_MAPPED_FILE",
	StatusFileRenamed:                  "STATUS_FILE_RENAMED",
	StatusBadImpersonationLevel:        "STATUS_BAD_IMPERSONATION_LEVEL",
	StatusInvalidSecurityDescr:         "STATUS_INVALID_SECURITY_DESCR",
	StatusSMBNoPreauthIntegrityHash:    "STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP",
	StatusServerUnavailable:            "STATUS_SERVER_UNAVAILABLE",
	StatusInvalidNetworkResponse:       "STATUS_INVALID_NETWORK_RESPONSE",
	StatusNetworkAccessDenied:          "STATUS_NETWORK_ACCESS_DENIED",
	StatusOplockNotGranted:             "STATUS_OPLOCK_NOT_GRANTED",
	StatusInvalidOplockProtocol:        "STATUS_INVALID_OPLOCK_PROTOCOL",
	StatusInvalidViewSize:              "STATUS_INVALID_VIEW_SIZE",
	StatusPipeEmpty:                    "STATUS_PIPE_EMPTY",
	StatusReparsePointNotResolved:      "STATUS_REPARSE_POINT_NOT_RESOLVED",
	StatusIllegalCharacter:             "STATUS_ILLEGAL_CHARACTER",
	StatusInvalidLevel:                 "STATUS_INVALID_LEVEL",
	StatusFileDeleted:                  "STATUS_FILE_DELETED",
	StatusNameTooLong:                  "STATUS_NAME_TOO_LONG",
	StatusNoSuchUser:                   "STATUS_NO_SUCH_USER",
	StatusTimeDifferenceAtDC:           "STATUS_TIME_DIFFERENCE_AT_DC",
	StatusQuotaExceeded:                "STATUS_QUOTA_EXCEEDED",
	StatusEncryptionFailed:             "STATUS_ENCRYPTION_FAILED",
	StatusDecryptionFailed:             "STATUS_DECRYPTION_FAILED",
	StatusAccessViolation:              "STATUS_ACCESS_VIOLATION",
	StatusSecurityStreamIsInconsistent: "STATUS_SECURITY_STREAM_IS_INCONSISTENT",
}
