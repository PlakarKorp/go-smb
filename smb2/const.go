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

// Package smb2 encodes and decodes SMB2/3 messages as specified in MS-SMB2.
// It holds no connection state: client and server build on it.
package smb2

// Command is an SMB2 command code.
type Command uint16

// Commands, MS-SMB2 2.2.1.2.
const (
	Negotiate Command = iota
	SessionSetup
	Logoff
	TreeConnect
	TreeDisconnect
	Create
	Close
	Flush
	Read
	Write
	Lock
	Ioctl
	Cancel
	Echo
	QueryDirectory
	ChangeNotify
	QueryInfo
	SetInfo
	OplockBreak
	ServerToClientNotification
)

var commandNames = [...]string{
	"NEGOTIATE", "SESSION_SETUP", "LOGOFF", "TREE_CONNECT", "TREE_DISCONNECT",
	"CREATE", "CLOSE", "FLUSH", "READ", "WRITE", "LOCK", "IOCTL", "CANCEL",
	"ECHO", "QUERY_DIRECTORY", "CHANGE_NOTIFY", "QUERY_INFO", "SET_INFO",
	"OPLOCK_BREAK", "SERVER_TO_CLIENT_NOTIFICATION",
}

func (c Command) String() string {
	if int(c) < len(commandNames) {
		return commandNames[c]
	}
	return "UNKNOWN"
}

// Dialect is a negotiated protocol revision.
type Dialect uint16

// Dialects, MS-SMB2 2.2.3.
const (
	SMB202    Dialect = 0x0202
	SMB210    Dialect = 0x0210
	SMB300    Dialect = 0x0300
	SMB302    Dialect = 0x0302
	SMB311    Dialect = 0x0311
	SMB2Wild  Dialect = 0x02ff
	SMB1Magic Dialect = 0xffff
)

func (d Dialect) String() string {
	switch d {
	case SMB202:
		return "2.0.2"
	case SMB210:
		return "2.1"
	case SMB300:
		return "3.0"
	case SMB302:
		return "3.0.2"
	case SMB311:
		return "3.1.1"
	case SMB2Wild:
		return "2.???"
	}
	return "unknown"
}

// Header flags, MS-SMB2 2.2.1.
const (
	FlagServerToRedir     uint32 = 0x00000001
	FlagAsyncCommand      uint32 = 0x00000002
	FlagRelatedOperations uint32 = 0x00000004
	FlagSigned            uint32 = 0x00000008
	FlagPriorityMask      uint32 = 0x00000070
	FlagDFSOperations     uint32 = 0x10000000
	FlagReplayOperation   uint32 = 0x20000000
)

// Security modes.
const (
	SigningEnabled  uint16 = 0x0001
	SigningRequired uint16 = 0x0002
)

// Global capabilities.
const (
	CapDFS               uint32 = 0x00000001
	CapLeasing           uint32 = 0x00000002
	CapLargeMTU          uint32 = 0x00000004
	CapMultiChannel      uint32 = 0x00000008
	CapPersistentHandles uint32 = 0x00000010
	CapDirectoryLeasing  uint32 = 0x00000020
	CapEncryption        uint32 = 0x00000040
	CapNotifications     uint32 = 0x00000080
)

// Negotiate context types.
const (
	PreauthIntegrityCapabilities uint16 = 0x0001
	EncryptionCapabilities       uint16 = 0x0002
	CompressionCapabilities      uint16 = 0x0003
	NetnameNegotiateContextID    uint16 = 0x0005
	TransportCapabilities        uint16 = 0x0006
	RDMATransformCapabilities    uint16 = 0x0007
	SigningCapabilities          uint16 = 0x0008
)

// Preauth hash algorithms.
const HashSHA512 uint16 = 0x0001

// Ciphers.
const (
	AES128CCM uint16 = 0x0001
	AES128GCM uint16 = 0x0002
	AES256CCM uint16 = 0x0003
	AES256GCM uint16 = 0x0004
)

// Signing algorithms.
const (
	HMACSHA256 uint16 = 0x0000
	AESCMAC    uint16 = 0x0001
	AESGMAC    uint16 = 0x0002
)

// Compression algorithms.
const (
	CompressionNone        uint16 = 0x0000
	CompressionLZNT1       uint16 = 0x0001
	CompressionLZ77        uint16 = 0x0002
	CompressionLZ77Huff    uint16 = 0x0003
	CompressionPatternV1   uint16 = 0x0004
	CompressionLZ4         uint16 = 0x0005
	CompressionFlagChained uint32 = 0x00000001
)

// Session setup flags.
const (
	SessionFlagBinding uint8 = 0x01

	SessionFlagIsGuest     uint16 = 0x0001
	SessionFlagIsNull      uint16 = 0x0002
	SessionFlagEncryptData uint16 = 0x0004
)

// Share types and flags.
const (
	ShareTypeDisk  uint8 = 0x01
	ShareTypePipe  uint8 = 0x02
	ShareTypePrint uint8 = 0x03

	ShareFlagManualCaching            uint32 = 0x00000000
	ShareFlagAutoCaching              uint32 = 0x00000010
	ShareFlagVDOCaching               uint32 = 0x00000020
	ShareFlagNoCaching                uint32 = 0x00000030
	ShareFlagDFS                      uint32 = 0x00000001
	ShareFlagDFSRoot                  uint32 = 0x00000002
	ShareFlagRestrictExclusiveOpens   uint32 = 0x00000100
	ShareFlagForceSharedDelete        uint32 = 0x00000200
	ShareFlagAllowNamespaceCaching    uint32 = 0x00000400
	ShareFlagAccessBasedDirectoryEnum uint32 = 0x00000800
	ShareFlagForceLevelIIOplock       uint32 = 0x00001000
	ShareFlagEnableHashV1             uint32 = 0x00002000
	ShareFlagEnableHashV2             uint32 = 0x00004000
	ShareFlagEncryptData              uint32 = 0x00008000
	ShareFlagIdentityRemoting         uint32 = 0x00040000
	ShareFlagCompressData             uint32 = 0x00100000
	ShareFlagIsolatedTransport        uint32 = 0x00200000

	ShareCapDFS                    uint32 = 0x00000008
	ShareCapContinuousAvailability uint32 = 0x00000010
	ShareCapScaleout               uint32 = 0x00000020
	ShareCapCluster                uint32 = 0x00000040
	ShareCapAsymmetric             uint32 = 0x00000080
	ShareCapRedirectToOwner        uint32 = 0x00000100
)

// Oplock levels.
const (
	OplockLevelNone      uint8 = 0x00
	OplockLevelII        uint8 = 0x01
	OplockLevelExclusive uint8 = 0x08
	OplockLevelBatch     uint8 = 0x09
	OplockLevelLease     uint8 = 0xff
)

// Lease states.
const (
	LeaseNone          uint32 = 0x00
	LeaseReadCaching   uint32 = 0x01
	LeaseHandleCaching uint32 = 0x02
	LeaseWriteCaching  uint32 = 0x04

	LeaseFlagBreakInProgress uint32 = 0x02
	LeaseFlagParentKeySet    uint32 = 0x04
	LeaseBreakAckRequired    uint32 = 0x01
)

// Impersonation levels.
const (
	Anonymous      uint32 = 0
	Identification uint32 = 1
	Impersonation  uint32 = 2
	Delegate       uint32 = 3
)

// Access mask bits, MS-SMB2 2.2.13.1.
const (
	FileReadData         uint32 = 0x00000001
	FileListDirectory    uint32 = 0x00000001
	FileWriteData        uint32 = 0x00000002
	FileAddFile          uint32 = 0x00000002
	FileAppendData       uint32 = 0x00000004
	FileAddSubdirectory  uint32 = 0x00000004
	FileReadEA           uint32 = 0x00000008
	FileWriteEA          uint32 = 0x00000010
	FileExecute          uint32 = 0x00000020
	FileTraverse         uint32 = 0x00000020
	FileDeleteChild      uint32 = 0x00000040
	FileReadAttributes   uint32 = 0x00000080
	FileWriteAttributes  uint32 = 0x00000100
	Delete               uint32 = 0x00010000
	ReadControl          uint32 = 0x00020000
	WriteDAC             uint32 = 0x00040000
	WriteOwner           uint32 = 0x00080000
	Synchronize          uint32 = 0x00100000
	AccessSystemSecurity uint32 = 0x01000000
	MaximumAllowed       uint32 = 0x02000000
	GenericAll           uint32 = 0x10000000
	GenericExecute       uint32 = 0x20000000
	GenericWrite         uint32 = 0x40000000
	GenericRead          uint32 = 0x80000000
)

// File attributes, MS-FSCC 2.6.
const (
	FileAttributeReadonly          uint32 = 0x00000001
	FileAttributeHidden            uint32 = 0x00000002
	FileAttributeSystem            uint32 = 0x00000004
	FileAttributeDirectory         uint32 = 0x00000010
	FileAttributeArchive           uint32 = 0x00000020
	FileAttributeNormal            uint32 = 0x00000080
	FileAttributeTemporary         uint32 = 0x00000100
	FileAttributeSparseFile        uint32 = 0x00000200
	FileAttributeReparsePoint      uint32 = 0x00000400
	FileAttributeCompressed        uint32 = 0x00000800
	FileAttributeOffline           uint32 = 0x00001000
	FileAttributeNotContentIndexed uint32 = 0x00002000
	FileAttributeEncrypted         uint32 = 0x00004000
	FileAttributeIntegrityStream   uint32 = 0x00008000
	FileAttributeNoScrubData       uint32 = 0x00020000
)

// Share access.
const (
	FileShareRead   uint32 = 0x00000001
	FileShareWrite  uint32 = 0x00000002
	FileShareDelete uint32 = 0x00000004
)

// Create dispositions.
const (
	FileSupersede   uint32 = 0x00000000
	FileOpen        uint32 = 0x00000001
	FileCreate      uint32 = 0x00000002
	FileOpenIf      uint32 = 0x00000003
	FileOverwrite   uint32 = 0x00000004
	FileOverwriteIf uint32 = 0x00000005
)

// Create options.
const (
	FileDirectoryFile           uint32 = 0x00000001
	FileWriteThrough            uint32 = 0x00000002
	FileSequentialOnly          uint32 = 0x00000004
	FileNoIntermediateBuffering uint32 = 0x00000008
	FileSynchronousIOAlert      uint32 = 0x00000010
	FileSynchronousIONonalert   uint32 = 0x00000020
	FileNonDirectoryFile        uint32 = 0x00000040
	FileCompleteIfOplocked      uint32 = 0x00000100
	FileNoEAKnowledge           uint32 = 0x00000200
	FileRandomAccess            uint32 = 0x00000800
	FileDeleteOnClose           uint32 = 0x00001000
	FileOpenByFileID            uint32 = 0x00002000
	FileOpenForBackupIntent     uint32 = 0x00004000
	FileNoCompression           uint32 = 0x00008000
	FileOpenRemoteInstance      uint32 = 0x00000400
	FileOpenRequiringOplock     uint32 = 0x00010000
	FileDisallowExclusive       uint32 = 0x00020000
	FileReserveOpfilter         uint32 = 0x00100000
	FileOpenReparsePoint        uint32 = 0x00200000
	FileOpenNoRecall            uint32 = 0x00400000
	FileOpenForFreeSpaceQuery   uint32 = 0x00800000
)

// Create actions.
const (
	FileSuperseded  uint32 = 0x00000000
	FileOpened      uint32 = 0x00000001
	FileCreated     uint32 = 0x00000002
	FileOverwritten uint32 = 0x00000003
)

// Info types for QUERY_INFO and SET_INFO.
const (
	InfoFile       uint8 = 0x01
	InfoFilesystem uint8 = 0x02
	InfoSecurity   uint8 = 0x03
	InfoQuota      uint8 = 0x04
)

// Security information flags.
const (
	OwnerSecurityInformation     uint32 = 0x00000001
	GroupSecurityInformation     uint32 = 0x00000002
	DACLSecurityInformation      uint32 = 0x00000004
	SACLSecurityInformation      uint32 = 0x00000008
	LabelSecurityInformation     uint32 = 0x00000010
	AttributeSecurityInformation uint32 = 0x00000020
	ScopeSecurityInformation     uint32 = 0x00000040
	BackupSecurityInformation    uint32 = 0x00010000
)

// Query directory flags.
const (
	RestartScans      uint8 = 0x01
	ReturnSingleEntry uint8 = 0x02
	IndexSpecified    uint8 = 0x04
	Reopen            uint8 = 0x10
)

// Change notify.
const (
	WatchTree uint16 = 0x0001

	FileNotifyChangeFileName    uint32 = 0x00000001
	FileNotifyChangeDirName     uint32 = 0x00000002
	FileNotifyChangeAttributes  uint32 = 0x00000004
	FileNotifyChangeSize        uint32 = 0x00000008
	FileNotifyChangeLastWrite   uint32 = 0x00000010
	FileNotifyChangeLastAccess  uint32 = 0x00000020
	FileNotifyChangeCreation    uint32 = 0x00000040
	FileNotifyChangeEA          uint32 = 0x00000080
	FileNotifyChangeSecurity    uint32 = 0x00000100
	FileNotifyChangeStreamName  uint32 = 0x00000200
	FileNotifyChangeStreamSize  uint32 = 0x00000400
	FileNotifyChangeStreamWrite uint32 = 0x00000800

	FileActionAdded          uint32 = 0x00000001
	FileActionRemoved        uint32 = 0x00000002
	FileActionModified       uint32 = 0x00000003
	FileActionRenamedOldName uint32 = 0x00000004
	FileActionRenamedNewName uint32 = 0x00000005
	FileActionAddedStream    uint32 = 0x00000006
	FileActionRemovedStream  uint32 = 0x00000007
	FileActionModifiedStream uint32 = 0x00000008
)

// Lock flags.
const (
	LockFlagShared          uint32 = 0x00000001
	LockFlagExclusive       uint32 = 0x00000002
	LockFlagUnlock          uint32 = 0x00000004
	LockFlagFailImmediately uint32 = 0x00000010
)

// Read and write flags.
const (
	ReadFlagUnbuffered        uint8  = 0x01
	ReadFlagRequestCompressed uint8  = 0x02
	WriteFlagWriteThrough     uint32 = 0x00000001
	WriteFlagUnbuffered       uint32 = 0x00000002
)

// Close flags.
const CloseFlagPostQueryAttrib uint16 = 0x0001

// IOCTL flags and control codes, MS-SMB2 2.2.31 and MS-FSCC 2.3.
const (
	IoctlIsFSCTL uint32 = 0x00000001

	FSCTLDfsGetReferrals           uint32 = 0x00060194
	FSCTLDfsGetReferralsEx         uint32 = 0x000601B0
	FSCTLPipePeek                  uint32 = 0x0011400C
	FSCTLPipeWait                  uint32 = 0x00110018
	FSCTLPipeTransceive            uint32 = 0x0011C017
	FSCTLSrvCopychunk              uint32 = 0x001440F2
	FSCTLSrvEnumerateSnapshots     uint32 = 0x00144064
	FSCTLSrvRequestResumeKey       uint32 = 0x00140078
	FSCTLSrvReadHash               uint32 = 0x001441BB
	FSCTLSrvCopychunkWrite         uint32 = 0x001480F2
	FSCTLLmrRequestResiliency      uint32 = 0x001401D4
	FSCTLQueryNetworkInterfaceInfo uint32 = 0x001401FC
	FSCTLSetReparsePoint           uint32 = 0x000900A4
	FSCTLGetReparsePoint           uint32 = 0x000900A8
	FSCTLDeleteReparsePoint        uint32 = 0x000900AC
	FSCTLFileLevelTrim             uint32 = 0x00098208
	FSCTLValidateNegotiateInfo     uint32 = 0x00140204
	FSCTLSetSparse                 uint32 = 0x000900C4
	FSCTLSetZeroData               uint32 = 0x000980C8
	FSCTLQueryAllocatedRanges      uint32 = 0x000940CF
	FSCTLDuplicateExtentsToFile    uint32 = 0x00098344
	FSCTLGetCompression            uint32 = 0x0009003C
	FSCTLSetCompression            uint32 = 0x0009C040
	FSCTLGetObjectID               uint32 = 0x0009009C
	FSCTLCreateOrGetObjectID       uint32 = 0x000900C0
	FSCTLGetIntegrityInformation   uint32 = 0x0009027C
	FSCTLQueryFileRegions          uint32 = 0x00090284
)

// File information classes, MS-FSCC 2.4.
const (
	FileDirectoryInformation              uint8 = 1
	FileFullDirectoryInformation          uint8 = 2
	FileBothDirectoryInformation          uint8 = 3
	FileBasicInformation                  uint8 = 4
	FileStandardInformation               uint8 = 5
	FileInternalInformation               uint8 = 6
	FileEaInformation                     uint8 = 7
	FileAccessInformation                 uint8 = 8
	FileNameInformation                   uint8 = 9
	FileRenameInformation                 uint8 = 10
	FileLinkInformation                   uint8 = 11
	FileNamesInformation                  uint8 = 12
	FileDispositionInformation            uint8 = 13
	FilePositionInformation               uint8 = 14
	FileFullEaInformation                 uint8 = 15
	FileModeInformation                   uint8 = 16
	FileAlignmentInformation              uint8 = 17
	FileAllInformation                    uint8 = 18
	FileAllocationInformation             uint8 = 19
	FileEndOfFileInformation              uint8 = 20
	FileAlternateNameInformation          uint8 = 21
	FileStreamInformation                 uint8 = 22
	FilePipeInformation                   uint8 = 23
	FilePipeLocalInformation              uint8 = 24
	FilePipeRemoteInformation             uint8 = 25
	FileCompressionInformation            uint8 = 28
	FileNetworkOpenInformation            uint8 = 34
	FileAttributeTagInformation           uint8 = 35
	FileIdBothDirectoryInformation        uint8 = 37
	FileIdFullDirectoryInformation        uint8 = 38
	FileValidDataLengthInformation        uint8 = 39
	FileShortNameInformation              uint8 = 40
	FileNormalizedNameInformation         uint8 = 48
	FileIdInformation                     uint8 = 59
	FileIdExtdDirectoryInformation        uint8 = 60
	FileDispositionInformationEx          uint8 = 64
	FileRenameInformationEx               uint8 = 65
	FileId64ExtdDirectoryInformation      uint8 = 78
	FileId64ExtdBothDirectoryInformation  uint8 = 79
	FileIdAllExtdDirectoryInformation     uint8 = 80
	FileIdAllExtdBothDirectoryInformation uint8 = 81
	FileStatInformation                   uint8 = 68
	FileStatLxInformation                 uint8 = 70
	FileCaseSensitiveInformation          uint8 = 71
)

// Filesystem information classes, MS-FSCC 2.5.
const (
	FileFsVolumeInformation      uint8 = 1
	FileFsLabelInformation       uint8 = 2
	FileFsSizeInformation        uint8 = 3
	FileFsDeviceInformation      uint8 = 4
	FileFsAttributeInformation   uint8 = 5
	FileFsControlInformation     uint8 = 6
	FileFsFullSizeInformation    uint8 = 7
	FileFsObjectIdInformation    uint8 = 8
	FileFsDriverPathInformation  uint8 = 9
	FileFsVolumeFlagsInformation uint8 = 10
	FileFsSectorSizeInformation  uint8 = 11
)

// Quota information class.
const FileQuotaInformation uint8 = 32
