#pragma once

#include "macosarm/address_space.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/macho_signature.hpp"

#include <cstddef>
#include <cstdint>
#include <array>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace macosarm {

constexpr std::uint32_t kDarwinSvcImmediate = 0x80;
constexpr std::uint64_t kDarwinSysExit = 1;
constexpr std::uint64_t kDarwinSysRead = 3;
constexpr std::uint64_t kDarwinSysWrite = 4;
constexpr std::uint64_t kDarwinSysOpen = 5;
constexpr std::uint64_t kDarwinSysOpenNocancel = 398;
constexpr std::uint64_t kDarwinSysUnlink = 10;
constexpr std::uint64_t kDarwinSysLink = 9;
constexpr std::uint64_t kDarwinSysRename = 128;
constexpr std::uint64_t kDarwinSysReadlink = 58;
constexpr std::uint64_t kDarwinSysSymlink = 57;
constexpr std::size_t kDarwinSymlinkReadLimit = 64 * 1024;
constexpr std::uint64_t kDarwinSysChdir = 12;
constexpr std::uint64_t kDarwinSysFchdir = 13;
constexpr std::uint64_t kDarwinSysMknod = 14;
constexpr std::uint64_t kDarwinSysGetfsstat = 18;
constexpr std::uint64_t kDarwinSysPtrace = 26;
constexpr std::uint64_t kDarwinSysCrossarchTrap = 38;
constexpr std::uint64_t kDarwinSysAcct = 51;
constexpr std::uint64_t kDarwinSysReboot = 55;
constexpr std::uint64_t kDarwinSysRevoke = 56;
constexpr std::uint64_t kDarwinSysChroot = 61;
constexpr std::uint64_t kDarwinSysOslogCoprocReg = 67;
constexpr std::uint64_t kDarwinSysOslogCoproc = 68;
constexpr std::uint64_t kDarwinSysSwapon = 85;
constexpr std::uint64_t kDarwinSysSettimeofday = 122;
constexpr std::uint64_t kDarwinSysAdjtime = 140;
constexpr std::uint64_t kDarwinSysSetprivexec = 152;
constexpr std::uint64_t kDarwinSysNfssvc = 155;
constexpr std::uint64_t kDarwinSysStatfs = 157;
constexpr std::uint64_t kDarwinSysFstatfs = 158;
constexpr std::uint64_t kDarwinSysUnmount = 159;
constexpr std::uint64_t kDarwinSysGetfh = 161;
constexpr std::uint64_t kDarwinSysFunmount = 164;
constexpr std::uint64_t kDarwinSysQuotactl = 165;
constexpr std::uint64_t kDarwinSysMount = 167;
constexpr std::uint64_t kDarwinSysKdebugTypefilter = 177;
constexpr std::uint64_t kDarwinSysPanicWithData = 185;
constexpr std::uint64_t kDarwinSysStat = 188;
constexpr std::uint64_t kDarwinSysFstat = 189;
constexpr std::uint64_t kDarwinSysLstat = 190;
constexpr std::uint64_t kDarwinSysGetdirentries = 196;
constexpr std::uint64_t kDarwinSysUndelete = 205;
constexpr std::uint64_t kDarwinSysGetdirentriesattr = 222;
constexpr std::uint64_t kDarwinSysSearchfs = 225;
constexpr std::uint64_t kDarwinSysDelete = 226;
constexpr std::uint64_t kDarwinSysCopyfile = 227;
constexpr std::uint64_t kDarwinSysInitgroups = 243;
constexpr std::uint64_t kDarwinSysFhopen = 248;
constexpr std::uint64_t kDarwinSysSemsys = 251;
constexpr std::uint64_t kDarwinSysMsgsys = 252;
constexpr std::uint64_t kDarwinSysShmsys = 253;
constexpr std::uint64_t kDarwinSysStatExtended = 279;
constexpr std::uint64_t kDarwinSysLstatExtended = 280;
constexpr std::uint64_t kDarwinSysFstatExtended = 281;
constexpr std::uint64_t kDarwinSysSettid = 285;
constexpr std::uint64_t kDarwinSysIdentitysvc = 293;
constexpr std::uint64_t kDarwinSysSettidWithPid = 311;
constexpr std::uint64_t kDarwinSysAudit = 350;
constexpr std::uint64_t kDarwinSysSetauid = 354;
constexpr std::uint64_t kDarwinSysSetauditAddr = 358;
constexpr std::uint64_t kDarwinSysAuditctl = 359;
constexpr std::uint64_t kDarwinSysLedger = 373;
constexpr std::uint64_t kDarwinSysMacExecve = 380;
constexpr std::uint64_t kDarwinSysMacGetFile = 382;
constexpr std::uint64_t kDarwinSysMacSetFile = 383;
constexpr std::uint64_t kDarwinSysMacGetLink = 384;
constexpr std::uint64_t kDarwinSysMacSetLink = 385;
constexpr std::uint64_t kDarwinSysMacGetProc = 386;
constexpr std::uint64_t kDarwinSysMacSetProc = 387;
constexpr std::uint64_t kDarwinSysMacGetFd = 388;
constexpr std::uint64_t kDarwinSysMacSetFd = 389;
constexpr std::uint64_t kDarwinSysMacGetPid = 390;
constexpr std::uint64_t kDarwinSysMacMount = 424;
constexpr std::uint64_t kDarwinSysMacGetMount = 425;
constexpr std::uint64_t kDarwinSysMacGetfsstat = 426;
constexpr std::uint64_t kDarwinSysAuditSessionJoin = 429;
constexpr std::uint64_t kDarwinSysAuditSessionPort = 432;
constexpr std::uint64_t kDarwinSysKasInfo = 439;
constexpr std::uint64_t kDarwinSysUsrctl = 445;
constexpr std::uint64_t kDarwinSysPeeloff = 449;
constexpr std::uint64_t kDarwinSysSocketDelegate = 450;
constexpr std::uint64_t kDarwinSysTelemetry = 451;
constexpr std::uint64_t kDarwinSysSystemOverride = 454;
constexpr std::uint64_t kDarwinSysSfiCtl = 456;
constexpr std::uint64_t kDarwinSysSfiPidctl = 457;
constexpr std::uint64_t kDarwinSysNecpMatchPolicy = 460;
constexpr std::uint64_t kDarwinSysFstatat = 469;
constexpr std::uint64_t kDarwinSysMremapEncrypted = 489;
constexpr std::uint64_t kDarwinSysNetagentTrigger = 490;
constexpr std::uint64_t kDarwinSysStackSnapshotWithConfig = 491;
constexpr std::uint64_t kDarwinSysMicrostackshot = 492;
constexpr std::uint64_t kDarwinSysGrabPgoData = 493;
constexpr std::uint64_t kDarwinSysNexusOpen = 503;
constexpr std::uint64_t kDarwinSysNexusRegister = 504;
constexpr std::uint64_t kDarwinSysNexusDeregister = 505;
constexpr std::uint64_t kDarwinSysNexusCreate = 506;
constexpr std::uint64_t kDarwinSysNexusDestroy = 507;
constexpr std::uint64_t kDarwinSysNexusGetOpt = 508;
constexpr std::uint64_t kDarwinSysNexusSetOpt = 509;
constexpr std::uint64_t kDarwinSysChannelOpen = 510;
constexpr std::uint64_t kDarwinSysChannelGetInfo = 511;
constexpr std::uint64_t kDarwinSysChannelSync = 512;
constexpr std::uint64_t kDarwinSysChannelGetOpt = 513;
constexpr std::uint64_t kDarwinSysChannelSetOpt = 514;
constexpr std::uint64_t kDarwinSysFsSnapshot = 518;
constexpr std::uint64_t kDarwinSysTerminateWithPayload = 520;
constexpr std::uint64_t kDarwinSysNecpSessionOpen = 522;
constexpr std::uint64_t kDarwinSysNecpSessionAction = 523;
constexpr std::uint64_t kDarwinSysNetQosGuideline = 525;
constexpr std::uint64_t kDarwinSysFmount = 526;
constexpr std::uint64_t kDarwinSysNtpAdjtime = 527;
constexpr std::uint64_t kDarwinSysNtpGettime = 528;
constexpr std::uint64_t kDarwinSysObjcBpAssistCfgNp = 535;
constexpr std::uint64_t kDarwinSysSharedRegionMapAndSlide2Np = 536;
constexpr std::uint64_t kDarwinSysPivotRoot = 537;
constexpr std::uint64_t kDarwinSysTrackerAction = 546;
constexpr std::uint64_t kDarwinSysDebugSyscallReject = 547;
constexpr std::uint64_t kDarwinSysDebugSyscallRejectConfig = 548;
constexpr std::uint64_t kDarwinSysGraftdmg = 549;
constexpr std::uint64_t kDarwinSysMapWithLinkingNp = 550;
constexpr std::uint64_t kDarwinSysRecordSystemEvent = 552;
constexpr std::uint64_t kDarwinSysUngraftdmg = 555;
constexpr std::uint64_t kDarwinSysPthreadChdir = 348;
constexpr std::uint64_t kDarwinSysPthreadFchdir = 349;
constexpr std::uint64_t kDarwinSysAioFsync = 313;
constexpr std::uint64_t kDarwinSysAioReturn = 314;
constexpr std::uint64_t kDarwinSysAioSuspend = 315;
constexpr std::uint64_t kDarwinSysAioCancel = 316;
constexpr std::uint64_t kDarwinSysAioError = 317;
constexpr std::uint64_t kDarwinSysAioRead = 318;
constexpr std::uint64_t kDarwinSysAioWrite = 319;
constexpr std::uint64_t kDarwinSysLioListio = 320;
constexpr std::uint64_t kDarwinSysAioSuspendNocancel = 421;
constexpr std::uint64_t kDarwinSysMkdir = 136;
constexpr std::uint64_t kDarwinSysRmdir = 137;
constexpr std::uint64_t kDarwinSysStat64 = 338;
constexpr std::uint64_t kDarwinSysLstat64 = 340;
constexpr std::uint64_t kDarwinSysOpenat = 463;
constexpr std::uint64_t kDarwinSysOpenatNocancel = 464;
constexpr std::uint64_t kDarwinSysRenameat = 465;
constexpr std::uint64_t kDarwinSysFstatat64 = 470;
constexpr std::uint64_t kDarwinSysLinkat = 471;
constexpr std::uint64_t kDarwinSysUnlinkat = 472;
constexpr std::uint64_t kDarwinSysReadlinkat = 473;
constexpr std::uint64_t kDarwinSysSymlinkat = 474;
constexpr std::uint64_t kDarwinSysMkdirat = 475;
constexpr std::uint64_t kDarwinSysTruncate = 200;
constexpr std::uint64_t kDarwinSysFtruncate = 201;
constexpr std::uint64_t kDarwinSysAccess = 33;
constexpr std::uint64_t kDarwinSysFaccessat = 466;
constexpr std::uint64_t kDarwinSysUtimes = 138;
constexpr std::uint64_t kDarwinSysFutimes = 139;
constexpr std::uint64_t kDarwinSysStatfs64 = 345;
constexpr std::uint64_t kDarwinSysFstatfs64 = 346;
constexpr std::uint64_t kDarwinSysGetfsstat64 = 347;
constexpr std::uint64_t kDarwinSysGetattrlist = 220;
constexpr std::uint64_t kDarwinSysGetattrlistbulk = 461;
constexpr std::uint64_t kDarwinSysFgetattrlist = 228;
constexpr std::uint64_t kDarwinSysGetattrlistat = 476;
constexpr std::uint64_t kDarwinSysOpenbyidNp = 479;
constexpr std::uint64_t kDarwinSysThreadSelfcounts = 186;
constexpr std::uint64_t kDarwinSysOpenDprotectedNp = 216;
constexpr std::uint64_t kDarwinSysFsgetpathExt = 217;
constexpr std::uint64_t kDarwinSysOpenatDprotectedNp = 218;
constexpr std::uint64_t kDarwinSysFsctl = 242;
constexpr std::uint64_t kDarwinSysFfsctl = 245;
constexpr std::uint64_t kDarwinSysOpenExtended = 277;
constexpr std::uint64_t kDarwinSysUmaskExtended = 278;
constexpr std::uint64_t kDarwinSysAccessExtended = 284;
constexpr std::uint64_t kDarwinSysSetsgroups = 287;
constexpr std::uint64_t kDarwinSysGetsgroups = 288;
constexpr std::uint64_t kDarwinSysSetwgroups = 289;
constexpr std::uint64_t kDarwinSysGetwgroups = 290;
constexpr std::uint64_t kDarwinSysMkdirExtended = 292;
constexpr std::uint64_t kDarwinSysVmPressureMonitor = 296;
constexpr std::uint64_t kDarwinSysIopolicysys = 322;
constexpr std::uint64_t kDarwinSysProcessPolicy = 323;
constexpr std::uint64_t kDarwinSysPthreadMarkcancel = 332;
constexpr std::uint64_t kDarwinSysPthreadCanceled = 333;
constexpr std::uint64_t kDarwinSysPidSuspend = 433;
constexpr std::uint64_t kDarwinSysPidResume = 434;
constexpr std::uint64_t kDarwinSysPidHibernate = 435;
constexpr std::uint64_t kDarwinSysPidShutdownSockets = 436;
constexpr std::uint64_t kDarwinSysMemorystatusControl = 440;
constexpr std::uint64_t kDarwinSysProcRlimitControl = 446;
constexpr std::uint64_t kDarwinSysProcUuidPolicy = 452;
constexpr std::uint64_t kDarwinSysMemorystatusGetLevel = 453;
constexpr std::uint64_t kDarwinSysVfsPurge = 455;
constexpr std::uint64_t kDarwinSysProcTraceLog = 477;
constexpr std::uint64_t kDarwinSysMachBridgeRemoteTime = 531;
constexpr std::uint64_t kDarwinSysLogData = 533;
constexpr std::uint64_t kDarwinSysProcInfoExtendedId = 545;
constexpr std::uint64_t kDarwinSysCoalition = 458;
constexpr std::uint64_t kDarwinSysCoalitionInfo = 459;
constexpr std::uint64_t kDarwinSysThreadSelfusage = 482;
constexpr std::uint64_t kDarwinSysPersona = 494;
constexpr std::uint64_t kDarwinSysMachEventlinkSignal = 496;
constexpr std::uint64_t kDarwinSysMachEventlinkWaitUntil = 497;
constexpr std::uint64_t kDarwinSysMachEventlinkSignalWaitUntil = 498;
constexpr std::uint64_t kDarwinSysAbortWithPayload = 521;
constexpr std::uint64_t kDarwinSysOsFaultWithPayload = 529;
constexpr std::uint64_t kDarwinSysCoalitionLedger = 532;
constexpr std::uint64_t kDarwinSysMemorystatusAvailableMemory = 534;
constexpr std::uint64_t kDarwinSysTaskInspectForPid = 538;
constexpr std::uint64_t kDarwinSysTaskReadForPid = 539;
constexpr std::uint64_t kDarwinSysFreadlink = 551;
constexpr std::uint64_t kDarwinSysMkfifoat = 553;
constexpr std::uint64_t kDarwinSysMknodat = 554;
constexpr std::uint64_t kDarwinSysCoalitionPolicySet = 556;
constexpr std::uint64_t kDarwinSysCoalitionPolicyGet = 557;
constexpr std::uint64_t kDarwinSysSetattrlistat = 524;
constexpr std::uint64_t kDarwinSysSysctl = 202;
constexpr std::uint64_t kDarwinSysSysctlbyname = 274;
constexpr std::uint64_t kDarwinSysSharedRegionCheck = 294;
constexpr std::uint64_t kDarwinSysSemwaitSignal = 334;
constexpr std::uint64_t kDarwinSysSemwaitSignalNocancel = 423;
constexpr std::size_t kDarwinMaxSysctlComponents = 12;
constexpr std::size_t kDarwinMaxSysctlNameLength = 1024;
constexpr std::size_t kDarwinStatfs64Size = 2168;
constexpr std::size_t kDarwinMaxFilesystems = 64;
constexpr std::uint32_t kDarwinMountReadonly = 0x00000001U;
constexpr std::uint32_t kDarwinMountLocal = 0x00001000U;
constexpr std::size_t kDarwinAttrlistSize = 24;
constexpr std::size_t kDarwinAttrMaxBuffer = 8192;
constexpr std::uint64_t kDarwinFsoptNofollow = 0x0001;
constexpr std::uint64_t kDarwinFsoptReportFullsize = 0x0004;
constexpr std::uint64_t kDarwinFsoptPackInvalid = 0x0008;
constexpr std::uint64_t kDarwinFsoptExtended = 0x0020;
constexpr std::uint64_t kDarwinFsoptNofirmlinkpath = 0x0080;
constexpr std::uint64_t kDarwinFsoptRealdev = 0x0200;
constexpr std::uint64_t kDarwinFsoptNofollowAny = 0x0800;
constexpr std::uint64_t kDarwinFsoptResolveBeneath = 0x1000;
constexpr std::uint32_t kDarwinAttrCmnName = 0x00000001;
constexpr std::uint32_t kDarwinAttrCmnDevid = 0x00000002;
constexpr std::uint32_t kDarwinAttrCmnFsid = 0x00000004;
constexpr std::uint32_t kDarwinAttrCmnObjtype = 0x00000008;
constexpr std::uint32_t kDarwinAttrCmnObjtag = 0x00000010;
constexpr std::uint32_t kDarwinAttrCmnObjid = 0x00000020;
constexpr std::uint32_t kDarwinAttrCmnObjpermanentid = 0x00000040;
constexpr std::uint32_t kDarwinAttrCmnScript = 0x00000100;
constexpr std::uint32_t kDarwinAttrCmnCrtime = 0x00000200;
constexpr std::uint32_t kDarwinAttrCmnModtime = 0x00000400;
constexpr std::uint32_t kDarwinAttrCmnChgtime = 0x00000800;
constexpr std::uint32_t kDarwinAttrCmnAcctime = 0x00001000;
constexpr std::uint32_t kDarwinAttrCmnBkuptime = 0x00002000;
constexpr std::uint32_t kDarwinAttrCmnFndrinfo = 0x00004000;
constexpr std::uint32_t kDarwinAttrCmnOwnerid = 0x00008000;
constexpr std::uint32_t kDarwinAttrCmnGrpid = 0x00010000;
constexpr std::uint32_t kDarwinAttrCmnAccessmask = 0x00020000;
constexpr std::uint32_t kDarwinAttrCmnFlags = 0x00040000;
constexpr std::uint32_t kDarwinAttrCmnUseraccess = 0x00200000;
constexpr std::uint32_t kDarwinAttrCmnFileid = 0x02000000;
constexpr std::uint32_t kDarwinAttrCmnFullpath = 0x08000000;
constexpr std::uint32_t kDarwinAttrCmnError = 0x20000000;
constexpr std::uint32_t kDarwinAttrCmnReturned = 0x80000000;
constexpr std::uint32_t kDarwinAttrDirLinkcount = 0x0001;
constexpr std::uint32_t kDarwinAttrDirEntrycount = 0x0002;
constexpr std::uint32_t kDarwinAttrDirMountstatus = 0x0004;
constexpr std::uint32_t kDarwinAttrDirIoblocksize = 0x0010;
constexpr std::uint32_t kDarwinAttrFileLinkcount = 0x0001;
constexpr std::uint32_t kDarwinAttrFileTotalsize = 0x0002;
constexpr std::uint32_t kDarwinAttrFileAllocsize = 0x0004;
constexpr std::uint32_t kDarwinAttrFileIoblocksize = 0x0008;
constexpr std::uint32_t kDarwinAttrFileDevtype = 0x0020;
constexpr std::uint32_t kDarwinAttrFileDatalength = 0x0200;
constexpr std::uint32_t kDarwinAttrFileDataallocsize = 0x0400;
constexpr std::uint32_t kDarwinAttrFileRsrclength = 0x1000;
constexpr std::uint32_t kDarwinAttrFileRsrcallocsize = 0x2000;
constexpr std::uint32_t kDarwinAttrVolFstype = 0x00000001;
constexpr std::uint32_t kDarwinAttrVolSize = 0x00000004;
constexpr std::uint32_t kDarwinAttrVolSpacefree = 0x00000008;
constexpr std::uint32_t kDarwinAttrVolSpaceavail = 0x00000010;
constexpr std::uint32_t kDarwinAttrVolMinallocation = 0x00000020;
constexpr std::uint32_t kDarwinAttrVolAllocationclump = 0x00000040;
constexpr std::uint32_t kDarwinAttrVolIoblocksize = 0x00000080;
constexpr std::uint32_t kDarwinAttrVolMountpoint = 0x00001000;
constexpr std::uint32_t kDarwinAttrVolName = 0x00002000;
constexpr std::uint32_t kDarwinAttrVolMountflags = 0x00004000;
constexpr std::uint32_t kDarwinAttrVolMounteddevice = 0x00008000;
constexpr std::uint32_t kDarwinAttrVolCapabilities = 0x00020000;
constexpr std::uint32_t kDarwinAttrVolUuid = 0x00040000;
constexpr std::uint32_t kDarwinAttrVolFstypename = 0x00100000;
constexpr std::uint32_t kDarwinAttrVolFssubtype = 0x00200000;
constexpr std::uint32_t kDarwinAttrVolOwner = 0x00400000;
constexpr std::uint32_t kDarwinAttrVolSpaceused = 0x00800000;
constexpr std::uint32_t kDarwinAttrVolAttributes = 0x40000000;
constexpr std::uint32_t kDarwinAttrVolInfo = 0x80000000;
constexpr std::int32_t kDarwinAtFdcwd = -2;
constexpr std::uint32_t kDarwinAtEaccess = 0x0010;
constexpr std::uint32_t kDarwinAtSymlinkNofollow = 0x0020;
constexpr std::uint32_t kDarwinAtSymlinkFollow = 0x0040;
constexpr std::uint32_t kDarwinAtRemovedir = 0x0080;
constexpr std::uint32_t kDarwinAtFdonly = 0x0400;
constexpr std::uint32_t kDarwinAtSymlinkNofollowAny = 0x0800;
constexpr std::uint32_t kDarwinAtResolveBeneath = 0x2000;
constexpr std::uint32_t kDarwinAccessExecute = 1;
constexpr std::uint32_t kDarwinAccessWrite = 2;
constexpr std::uint32_t kDarwinAccessRead = 4;
constexpr std::uint32_t kDarwinAccessExtendedMask = 0x003ffe00;
constexpr std::uint64_t kDarwinSysGetdirentries64 = 344;
constexpr std::size_t kDarwinDirectoryReadLimit = 64 * 1024;
constexpr std::size_t kDarwinDirectoryExtendedBufferSize = 1024;
constexpr std::size_t kDarwinDirentNameOffset = 21;
// XNU DIRENT64_LEN uses sizeof(direntry) == 1048 and 8-byte padding.
[[nodiscard]] constexpr std::size_t darwin_dirent64_record_size(std::size_t name_length) noexcept {
    return name_length <= 1023 ? (name_length + 32) & ~std::size_t{7} : 0;
}
constexpr std::size_t kDarwinMaxPathLength = 1024; // XNU MAXPATHLEN, including NUL.
constexpr std::uint64_t kDarwinSysFork = 2;
constexpr std::uint64_t kDarwinSysExecve = 59;
constexpr std::uint64_t kDarwinSysVfork = 66;
constexpr std::uint64_t kDarwinSysGetpid = 20;
constexpr std::uint64_t kDarwinSysProcInfo = 336;
constexpr std::uint64_t kDarwinSysGetuid = 24;
constexpr std::uint64_t kDarwinSysGeteuid = 25;
constexpr std::uint64_t kDarwinSysGetppid = 39;
constexpr std::uint64_t kDarwinSysGetegid = 43;
constexpr std::uint64_t kDarwinSysGetgid = 47;
constexpr std::uint64_t kDarwinSysGetgroups = 79;
constexpr std::uint64_t kDarwinSysMunmap = 73;
constexpr std::uint64_t kDarwinSysMprotect = 74;
constexpr std::uint64_t kDarwinSysMadvise = 75;
constexpr std::uint64_t kDarwinSysMincore = 78;
constexpr std::uint64_t kDarwinSysMmap = 197;
// XNU syscalls.master: int msync(caddr_t addr, size_t len, int flags).
// The nocancel entry has the same VM contract.
constexpr std::uint64_t kDarwinSysMsync = 65;
constexpr std::uint64_t kDarwinSysMsyncNocancel = 405;
constexpr std::uint64_t kDarwinSysIssetugid = 327;
constexpr std::uint64_t kDarwinSysBsdthreadCreate = 360;
constexpr std::uint64_t kDarwinSysBsdthreadTerminate = 361;
constexpr std::uint64_t kDarwinSysBsdthreadRegister = 366;
constexpr std::uint64_t kDarwinSysWorkqOpen = 367;
constexpr std::uint64_t kDarwinSysWorkqKernreturn = 368;
constexpr std::uint64_t kDarwinSysKeventQos = 374;
constexpr std::uint64_t kDarwinSysKeventId = 375;
constexpr std::uint64_t kDarwinSysBsdthreadCtl = 478;
constexpr std::uint64_t kDarwinSysUlockWait = 515;
constexpr std::uint64_t kDarwinSysUlockWake = 516;
constexpr std::uint64_t kDarwinSysUlockWait2 = 544;
constexpr std::uint32_t kDarwinUlockNoErrno = 0x01000000;
constexpr std::uint64_t kDarwinSysThreadSelfid = 372;
constexpr std::uint64_t kDarwinSysReadNocancel = 396;
constexpr std::uint64_t kDarwinSysWriteNocancel = 397;
constexpr std::uint64_t kDarwinSysWorkIntervalCtl = 499;
constexpr std::uint64_t kDarwinSysGetentropy = 500;
constexpr std::uint64_t kDarwinSysKqueueWorkloopCtl = 530;
constexpr std::uint64_t kDarwinSysPreadv = 540;
constexpr std::uint64_t kDarwinSysPwritev = 541;
constexpr std::uint64_t kDarwinSysPreadvNocancel = 542;
constexpr std::uint64_t kDarwinSysPwritevNocancel = 543;
// XNU syscalls.master #116: int gettimeofday(struct timeval *tp,
// struct timezone *tzp, uint64_t *mach_absolute_time).
constexpr std::uint64_t kDarwinSysGettimeofday = 116;
constexpr std::uint64_t kDarwinSysGethostuuid = 142;
constexpr std::uint64_t kDarwinSysMacSyscall = 381;
// XNU syscalls.master #6: int close(int fd). #399 close_nocancel shares its
// argument and error contract; only the pthread cancellation point differs.
constexpr std::uint64_t kDarwinSysClose = 6;
constexpr std::uint64_t kDarwinSysCloseNocancel = 399;
// XNU syscalls.master #339: int fstat64(int fd, user_addr_t ub). arm64 has
// only 64-bit inodes, so libSystem routes fstat(3) to this entry point and
// XNU copies out the 144-byte arm64 struct stat64 (__DARWIN_STRUCT_STAT64).
constexpr std::uint64_t kDarwinSysFstat64 = 339;
constexpr std::size_t kDarwinStat64Size = 144;
// XNU bsd/sys/_types/_s_ifmt.h: st_mode file-type bits.
constexpr std::uint16_t kDarwinModeTypeMask = 0170000;    // S_IFMT
constexpr std::uint16_t kDarwinModeFifo = 0010000;        // S_IFIFO
constexpr std::uint16_t kDarwinModeCharDevice = 0020000;  // S_IFCHR
constexpr std::uint16_t kDarwinModeDirectory = 0040000;   // S_IFDIR
constexpr std::uint16_t kDarwinModeBlockDevice = 0060000; // S_IFBLK
constexpr std::uint16_t kDarwinModeRegular = 0100000;     // S_IFREG
constexpr std::uint16_t kDarwinModeSymlink = 0120000;     // S_IFLNK
constexpr std::uint16_t kDarwinModeSocket = 0140000;      // S_IFSOCK
// XNU syscalls.master #54: int ioctl(int fd, u_long com, caddr_t data). The
// command keeps all 64 register bits: XNU never truncates it, so a command
// with high bits set matches no request and the device reports ENOTTY.
constexpr std::uint64_t kDarwinSysIoctl = 54;
// XNU bsd/sys/ioccom.h: bits 29-31 of a command give its copy direction and
// bits 16-28 its argument size. ioctl copies an IOC_IN argument in before it
// resolves the descriptor, and copies an IOC_OUT result out only on success.
constexpr std::uint64_t kDarwinIocOut = 0x40000000;
constexpr std::uint64_t kDarwinIocIn = 0x80000000;
constexpr std::uint64_t kDarwinIocParmMask = 0x1fff;
// XNU bsd/sys/ttycom.h on arm64: TIOCGETA is _IOR('t', 19, struct termios),
// issued by tcgetattr(3) and isatty(3), and TIOCGWINSZ is
// _IOR('t', 104, struct winsize). The LP64 struct termios is 72 bytes: four
// 8-byte tcflag_t, c_cc[NCCS], 4 padding bytes, then two 8-byte speed_t.
// struct winsize is four unsigned shorts: rows, columns, x and y pixels.
constexpr std::uint64_t kDarwinIoctlTiocgeta = 0x40487413;
constexpr std::uint64_t kDarwinIoctlTiocseta = 0x80487414;
constexpr std::uint64_t kDarwinIoctlTiocsetaw = 0x80487415;
constexpr std::uint64_t kDarwinIoctlTiocsetaf = 0x80487416;
constexpr std::uint64_t kDarwinIoctlTiocflush = 0x80047410;
constexpr std::uint64_t kDarwinIoctlTiocptyunlk = 0x20007452;
constexpr std::uint64_t kDarwinIoctlTiocptygname = 0x40807453;
constexpr std::uint64_t kDarwinIoctlTiocptygrant = 0x20007454;
constexpr std::uint64_t kDarwinIoctlTiocsctty = 0x20007461;
constexpr std::uint64_t kDarwinIoctlTiocgsid = 0x40047463;
constexpr std::uint64_t kDarwinIoctlTiocswinsz = 0x80087467;
constexpr std::uint64_t kDarwinIoctlTiocgwinsz = 0x40087468;
constexpr std::uint64_t kDarwinIoctlTiocnotty = 0x20007471;
constexpr std::uint64_t kDarwinIoctlTiocoutq = 0x40047473;
constexpr std::uint64_t kDarwinIoctlTiocspgrp = 0x80047476;
constexpr std::uint64_t kDarwinIoctlTiocgpgrp = 0x40047477;
constexpr std::size_t kDarwinTermiosSize = 72;
constexpr std::size_t kDarwinTermiosControlCharCount = 20; // NCCS
constexpr std::size_t kDarwinWinsizeSize = 8;
constexpr std::size_t kDarwinPtyNameSize = 128;
// XNU bsd/sys/filio.h requests that sys_generic.c's ioctl handles itself on
// the file table entry instead of forwarding to the device. FIOCLEX and
// FIONCLEX set and clear the descriptor's own close-on-exec flag, as fcntl(2)
// F_SETFD does. FIONBIO and FIOASYNC take an int: nonzero sets O_NONBLOCK
// (O_ASYNC) in the open file description's status flags and zero clears it,
// before the file is handed the new I/O mode, as fcntl(2) F_SETFL does for
// each flag. Ownership is not modeled for ioctl yet, so FIOSETOWN and
// FIOGETOWN are never acknowledged.
constexpr std::uint64_t kDarwinIoctlFioclex = 0x20006601;   // _IO('f', 1)
constexpr std::uint64_t kDarwinIoctlFionclex = 0x20006602;  // _IO('f', 2)
constexpr std::uint64_t kDarwinIoctlFiodtype = 0x4004667a;  // _IOR('f', 122, int)
constexpr std::uint64_t kDarwinIoctlFiogetown = 0x4004667b; // _IOR('f', 123, int)
constexpr std::uint64_t kDarwinIoctlFiosetown = 0x8004667c; // _IOW('f', 124, int)
constexpr std::uint64_t kDarwinIoctlFioasync = 0x8004667d;  // _IOW('f', 125, int)
constexpr std::uint64_t kDarwinIoctlFionbio = 0x8004667e;   // _IOW('f', 126, int)
constexpr std::uint64_t kDarwinIoctlFionread = 0x4004667f;  // _IOR('f', 127, int)
// XNU bsd/sys/sockio.h interface configuration ioctls (LP64 arm64: sizeof(struct ifreq)=32,
// #pragma pack(4) sizeof(struct ifconf)=12).
constexpr std::uint64_t kDarwinIoctlSiocgifflags = 0xc0206911;   // _IOWR('i', 17, struct ifreq)
constexpr std::uint64_t kDarwinIoctlSiocgifaddr = 0xc0206921;    // _IOWR('i', 33, struct ifreq)
constexpr std::uint64_t kDarwinIoctlSiocgifdstaddr = 0xc0206922; // _IOWR('i', 34, struct ifreq)
constexpr std::uint64_t kDarwinIoctlSiocgifbrdaddr = 0xc0206923; // _IOWR('i', 35, struct ifreq)
constexpr std::uint64_t kDarwinIoctlSiocgifconf = 0xc00c6924;    // _IOWR('i', 36, struct ifconf)
constexpr std::uint64_t kDarwinIoctlSiocgifnetmask = 0xc0206925; // _IOWR('i', 37, struct ifreq)
constexpr std::uint64_t kDarwinIoctlSiocgifmtu = 0xc0206933;     // _IOWR('i', 51, struct ifreq)
constexpr std::uint64_t kDarwinIoctlSiocgifindex = 0xc0206920;   // _IOWR('i', 32, struct ifreq)
constexpr std::uint64_t kDarwinIoctlFionwrite = 0x40046677;      // _IOR('f', 119, int)
constexpr std::uint64_t kDarwinIoctlFionspace = 0x40046676;      // _IOR('f', 118, int)
constexpr std::uint64_t kDarwinIoctlTiocexcl = 0x2000740d;       // _IO('t', 13)
constexpr std::uint64_t kDarwinIoctlTiocnxcl = 0x2000740e;       // _IO('t', 14)
constexpr std::uint64_t kDarwinIoctlTiocmget = 0x4004746a;       // _IOR('t', 106, int)
// XNU syscalls.master #121: user_ssize_t writev(int fd, struct iovec *iovp,
// u_int iovcnt). #412 writev_nocancel shares its argument and error
// contract; only the pthread cancellation point differs. iovcnt is a u_int,
// so only w2 counts, and it must lie in [1, UIO_MAXIOV] (bsd/sys/uio.h).
// Each LP64 struct iovec is a 16-byte {iov_base, iov_len} pair. After the
// descriptor resolves, no iov_len and no running total of them may exceed
// SSIZE_MAX (uio_calculateresid_user in bsd/kern/kern_subr.c, EINVAL).
constexpr std::uint64_t kDarwinSysWritev = 121;
constexpr std::uint64_t kDarwinSysWritevNocancel = 412;
constexpr std::uint32_t kDarwinIovMax = 1024; // UIO_MAXIOV
constexpr std::size_t kDarwinIovecSize = 16;
// XNU syscalls.master #120: user_ssize_t readv(int fd, struct iovec *iovp,
// u_int iovcnt). #411 readv_nocancel shares its argument and error
// contract; only the pthread cancellation point differs. readv_nocancel in
// bsd/kern/sys_generic.c validates iovcnt and the iovec array exactly as
// writev does (EINVAL, then EFAULT, then EINVAL) before rd_uio resolves the
// descriptor (EBADF).
constexpr std::uint64_t kDarwinSysReadv = 120;
constexpr std::uint64_t kDarwinSysReadvNocancel = 411;
// XNU syscalls.master #199: off_t lseek(int fd, off_t offset, int whence).
// The 64-bit offset arrives whole in x1 and the new offset returns whole in
// x0. fd and whence are ints, so only w0 and w2 count. lseek in
// bsd/vfs/vfs_syscalls.c resolves the descriptor first (EBADF). It then
// rejects a non-vnode descriptor such as a pipe or socket, a FIFO or a
// terminal (ESPIPE), and only after that checks whence (EINVAL). A positive
// offset whose sum wraps negative is EOVERFLOW. Any other negative result
// is EINVAL, except on a character device. Slot #19 is the retired old
// lseek (ENOSYS).
constexpr std::uint64_t kDarwinSysLseek = 199;
// XNU bsd/sys/_types/_seek_set.h whence values.
constexpr std::uint32_t kDarwinSeekSet = 0;  // SEEK_SET (L_SET)
constexpr std::uint32_t kDarwinSeekCur = 1;  // SEEK_CUR (L_INCR)
constexpr std::uint32_t kDarwinSeekEnd = 2;  // SEEK_END (L_XTND)
constexpr std::uint32_t kDarwinSeekHole = 3; // SEEK_HOLE
constexpr std::uint32_t kDarwinSeekData = 4; // SEEK_DATA
// XNU syscalls.master #153: user_ssize_t pread(int fd, user_addr_t buf,
// user_size_t nbyte, off_t offset), and #154 pwrite with the same
// arguments. #414 pread_nocancel and #415 pwrite_nocancel share their
// argument and error contracts; only the pthread cancellation point
// differs. fd is an int, so only w0 counts; nbyte and the off_t offset
// arrive whole in x2 and x3. In bsd/kern/sys_generic.c pwrite first
// rejects an offset of exactly -1 (EINVAL). Both then reject an nbyte above
// INT_MAX (EINVAL) and resolve the descriptor (EBADF, also when it is not
// open for reading or for writing). A non-vnode descriptor or a FIFO
// cannot be accessed at an offset (ESPIPE), nor can a terminal (ENXIO).
// vn_read and vn_write in bsd/vfs/vfs_vnops.c then reject a negative
// offset except on a character device (EINVAL), and shorten a transfer
// that would pass INT64_MAX. At INT64_MAX itself a read transfers nothing
// and a write fails with EFBIG. Neither moves the descriptor's file
// offset, and pwrite ignores O_APPEND.
constexpr std::uint64_t kDarwinSysPread = 153;
constexpr std::uint64_t kDarwinSysPwrite = 154;
constexpr std::uint64_t kDarwinSysPreadNocancel = 414;
constexpr std::uint64_t kDarwinSysPwriteNocancel = 415;
// XNU syscalls.master #194: int getrlimit(u_int which, struct rlimit *rlp).
// getrlimit in bsd/kern/kern_resource.c takes which as a u_int, so only w0
// counts, and strips _RLIMIT_POSIX_FLAG from it first. A resource at or
// above RLIM_NLIMITS then reports EINVAL; otherwise proc_limitget's soft and
// hard limits are copied out as the 16-byte LP64 struct rlimit { rlim_t
// rlim_cur; rlim_t rlim_max; }, or EFAULT. Limits come only from the host's
// view of the translated process, never a fabricated limit, and the
// dispatcher encodes the record itself.
constexpr std::uint64_t kDarwinSysGetrlimit = 194;
constexpr std::uint32_t kDarwinRlimitPosixFlag = 0x1000; // _RLIMIT_POSIX_FLAG
constexpr std::uint32_t kDarwinRlimitCpu = 0;            // RLIMIT_CPU
constexpr std::uint32_t kDarwinRlimitFsize = 1;          // RLIMIT_FSIZE
constexpr std::uint32_t kDarwinRlimitData = 2;           // RLIMIT_DATA
constexpr std::uint32_t kDarwinRlimitStack = 3;          // RLIMIT_STACK
constexpr std::uint32_t kDarwinRlimitCore = 4;           // RLIMIT_CORE
constexpr std::uint32_t kDarwinRlimitAs = 5;             // RLIMIT_AS, alias RLIMIT_RSS
constexpr std::uint32_t kDarwinRlimitMemlock = 6;        // RLIMIT_MEMLOCK
constexpr std::uint32_t kDarwinRlimitNproc = 7;          // RLIMIT_NPROC
constexpr std::uint32_t kDarwinRlimitNofile = 8;         // RLIMIT_NOFILE
constexpr std::uint32_t kDarwinRlimNlimits = 9;          // RLIM_NLIMITS
constexpr std::uint64_t kDarwinRlimInfinity = (std::uint64_t{1} << 63U) - 1U; // RLIM_INFINITY
constexpr std::size_t kDarwinRlimitSize = 16;            // LP64 struct rlimit
// XNU syscalls.master #195: int setrlimit(u_int which, struct rlimit *rlp).
// setrlimit in bsd/kern/kern_resource.c copies the 16-byte LP64 struct
// rlimit in before anything else, so a bad rlp is EFAULT whatever which is.
// dosetrlimit then strips _RLIMIT_POSIX_FLAG from the u_int which (only w0
// counts) and reports EINVAL for a resource at or above RLIM_NLIMITS. Against
// a snapshot of the current limits, a new soft limit above the new hard limit
// is EINVAL, and raising either limit above the current hard limit needs
// suser(), which the synthetic non-root user never passes, so it is EPERM.
// Only a request that passes every check reaches the host, which applies any
// resource-specific effect and commits the limits as proc_limitupdate does.
constexpr std::uint64_t kDarwinSysSetrlimit = 195;
// XNU syscalls.master #89: int sys_getdtablesize(void). sys_getdtablesize in
// bsd/kern/kern_descrip.c always succeeds and returns
// proc_limitgetcur_nofile(p): the soft RLIMIT_NOFILE limit capped at the int
// maxfilesperproc, as (int)MIN(lim, maxfilesperproc). The soft limit comes
// only from the host's view of the translated process and is held to the
// getrlimit contract. The modeled kern.maxfilesperproc ceiling is INT_MAX,
// matching the descriptor integer range. A host
// that cannot report the limit fails closed with its error, never a
// fabricated table size.
constexpr std::uint64_t kDarwinSysGetdtablesize = 89;
// XNU syscalls.master #41: int dup(u_int fd). sys_dup in
// bsd/kern/kern_descrip.c resolves the descriptor through fp_lookup, which
// takes the u_int as an int, so only w0 counts and a value with bit 31 set
// is a negative descriptor and EBADF. fdalloc then takes the lowest free
// slot at or above 0 that lies below the soft RLIMIT_NOFILE limit, or fails
// with EMFILE, and finishdup points that slot at the same open file
// description with the new descriptor's own close-on-exec flag clear, as
// it passes no FP_CLOEXEC. The host owns the descriptor table and performs
// both steps; the dispatcher returns the new descriptor in x0. A host
// result that is negative, or that names fd itself, which is still open and
// so never the lowest free slot, is a host contract violation rather than a
// descriptor the guest could be handed.
constexpr std::uint64_t kDarwinSysDup = 41;
// XNU syscalls.master #90: int dup2(u_int from, u_int to). dup2 in
// bsd/kern/kern_descrip.c takes both u_ints as ints, so only w0 and w1
// count. fp_lookup first resolves from (EBADF, also for a negative from),
// then a to that is negative or at or above the soft RLIMIT_NOFILE limit is
// EBADF. A to equal to from then returns to and changes nothing, not even
// its close-on-exec flag. Otherwise a descriptor already open at to is
// closed, its close error discarded as fp_close_and_unlock's is, and
// finishdup points to at from's open file description with to's own
// close-on-exec flag clear. A negative from or to is EBADF whichever check
// XNU reaches first, so neither reaches the host, which owns the descriptor
// table and performs every later step; the dispatcher returns to in x0. A
// host success that names any descriptor but to is a host contract
// violation rather than a descriptor the guest could be handed.
constexpr std::uint64_t kDarwinSysDup2 = 90;
// XNU syscalls.master #92: int fcntl(int fd, int cmd, long arg), and #406
// fcntl_nocancel with the same argument and error contract; only the
// pthread cancellation point differs. fd and cmd are ints, so only w0 and
// w1 count; arg arrives whole in x2. sys_fcntl_nocancel in
// bsd/kern/kern_descrip.c first resolves the descriptor through fp_lookup
// (EBADF, also for a negative fd). F_GETFD then returns FD_CLOEXEC while
// the descriptor's own close-on-exec flag is set, F_SETFD sets or clears
// that flag from bit 0 of arg alone, and F_GETFL returns the open file
// description's status flags in open(2) form, OFLAGS(f_flag). F_SETFL
// reads only the int low half of arg and converts it with FFLAGS: plus one,
// or with O_EXEC set the access mode bits cleared instead. The plus one can
// carry, so an arg of O_ACCMODE sets O_NONBLOCK exactly as on XNU. Only the
// FCNTLFLAGS bits of f_flag change and the access mode never does. F_SETFL
// then hands the new O_NONBLOCK state to the file through FIONBIO and the
// new O_ASYNC state through FIOASYNC. A FIONBIO failure is reported with
// f_flag already changed; a FIOASYNC failure clears O_NONBLOCK again,
// returns the file to blocking I/O and reports the FIOASYNC error. F_DUPFD
// and F_DUPFD_CLOEXEC read only the int low half of arg as the lowest
// descriptor the duplicate may take: one that is negative or at or above
// the soft RLIMIT_NOFILE limit is EINVAL. fdalloc then takes the lowest
// free descriptor at or above it, or fails with EMFILE when none is free
// below the limit, and finishdup points it at fd's open file description
// with its own close-on-exec flag set only for F_DUPFD_CLOEXEC; the
// duplicate is returned in x0. Guarded descriptors are not modeled, so
// GUARD_DUP never applies. F_SETNOSIGPIPE reads only the int low half of
// arg and sets the open file description's FG_NOSIGPIPE flag while it is
// nonzero, clearing the flag otherwise, so every descriptor naming that
// description sees the change; F_GETNOSIGPIPE returns 1 while the flag is
// set and 0 otherwise. Sockets, which keep SO_NOSIGPIPE instead, are not
// modeled. Every other command reports ENOSYS once the descriptor
// resolves, never a fabricated success.
constexpr std::uint64_t kDarwinSysFcntl = 92;
constexpr std::uint64_t kDarwinSysFcntlNocancel = 406;
constexpr std::uint32_t kDarwinFcntlDupfd = 0; // F_DUPFD
constexpr std::uint32_t kDarwinFcntlGetfd = 1; // F_GETFD
constexpr std::uint32_t kDarwinFcntlSetfd = 2; // F_SETFD
constexpr std::uint32_t kDarwinFcntlGetfl = 3; // F_GETFL
constexpr std::uint32_t kDarwinFcntlSetfl = 4; // F_SETFL
constexpr std::uint32_t kDarwinFcntlGetpath = 50; // F_GETPATH
constexpr std::uint32_t kDarwinFcntlGetpathNofirmlink = 102; // F_GETPATH_NOFIRMLINK
constexpr std::uint32_t kDarwinFcntlDupfdCloexec = 67; // F_DUPFD_CLOEXEC
constexpr std::uint32_t kDarwinFcntlSetnosigpipe = 73; // F_SETNOSIGPIPE
constexpr std::uint32_t kDarwinFcntlGetnosigpipe = 74; // F_GETNOSIGPIPE
constexpr std::uint32_t kDarwinFcntlAddfilesigsReturn = 97;
constexpr std::uint32_t kDarwinFcntlCheckLv = 98;
constexpr std::uint32_t kDarwinFdCloexec = 1;  // FD_CLOEXEC
// XNU bsd/sys/fcntl.h status flags F_GETFL can report: an access mode plus
// FMASK's O_NONBLOCK, O_APPEND, O_ASYNC, O_FSYNC and O_DSYNC.
constexpr std::uint32_t kDarwinOpenReadOnly = 0x0000;   // O_RDONLY
constexpr std::uint32_t kDarwinOpenWriteOnly = 0x0001;  // O_WRONLY
constexpr std::uint32_t kDarwinOpenReadWrite = 0x0002;  // O_RDWR
constexpr std::uint32_t kDarwinOpenAccessMode = 0x0003; // O_ACCMODE
constexpr std::uint32_t kDarwinOpenNonblock = 0x0004;   // O_NONBLOCK
constexpr std::uint32_t kDarwinOpenAppend = 0x0008;     // O_APPEND
constexpr std::uint32_t kDarwinOpenAsync = 0x0040;      // O_ASYNC
constexpr std::uint32_t kDarwinOpenFsync = 0x0080;      // O_FSYNC
constexpr std::uint32_t kDarwinOpenNoFollow = 0x0100;   // O_NOFOLLOW
constexpr std::uint32_t kDarwinOpenCreate = 0x0200;     // O_CREAT
constexpr std::uint32_t kDarwinOpenTruncate = 0x0400;   // O_TRUNC
constexpr std::uint32_t kDarwinOpenExclusive = 0x0800;  // O_EXCL
constexpr std::uint32_t kDarwinOpenEvtOnly = 0x00008000; // O_EVTONLY
constexpr std::uint32_t kDarwinOpenNoctty = 0x00020000; // O_NOCTTY
constexpr std::uint32_t kDarwinOpenDirectory = 0x00100000; // O_DIRECTORY
constexpr std::uint32_t kDarwinOpenSymlink = 0x00200000;   // O_SYMLINK
constexpr std::uint32_t kDarwinOpenNoFollowAny = 0x20000000; // O_NOFOLLOW_ANY
constexpr std::uint32_t kDarwinOpenCloseOnExec = 0x01000000; // O_CLOEXEC
constexpr std::uint32_t kDarwinOpenDsync = 0x400000;    // O_DSYNC
// O_EXEC never reaches F_GETFL here; it only steers FFLAGS for F_SETFL.
constexpr std::uint32_t kDarwinOpenExec = 0x40000000;   // O_EXEC
// XNU bsd/sys/fcntl.h FCNTLFLAGS: the f_flag bits F_SETFL may change. These
// kernel F-flags share their open(2) bit positions.
constexpr std::uint32_t kDarwinFcntlSettableFlags =
    kDarwinOpenNonblock | kDarwinOpenAppend | kDarwinOpenAsync | kDarwinOpenFsync |
    kDarwinOpenDsync;
// XNU syscalls.master #95: int fsync(int fd), #408 fsync_nocancel with the
// same argument and error contract, and #187: int fdatasync(int fd). Only
// the pthread cancellation point differs between fsync and fsync_nocancel.
// fd is an int, so only w0 counts. All three reach fsync_common in
// bsd/vfs/vfs_syscalls.c, which first resolves fd through fp_getfvp: a
// negative or unknown descriptor is EBADF, and one that names no vnode, such
// as a pipe or socket, is ENOTSUP. VNOP_FSYNC then asks the file system to
// move the file to stable storage: MNT_WAIT for fsync and fsync_nocancel,
// and for fdatasync MNT_DWAIT, which needs only the data and the metadata
// that retrieving it depends on. A character device such as a terminal
// keeps no buffered data, so spec_fsync succeeds without writing anything.
// No guest memory is read or written, and success always returns 0.
constexpr std::uint64_t kDarwinSysFsync = 95;
constexpr std::uint64_t kDarwinSysFdatasync = 187;
constexpr std::uint64_t kDarwinSysFsyncNocancel = 408;

// XNU bsd/kern/syscalls.master POSIX signal services.
constexpr std::uint64_t kDarwinSysKill = 37;
constexpr std::uint64_t kDarwinSysSigaction = 46;
constexpr std::uint64_t kDarwinSysSigprocmask = 48;
constexpr std::uint64_t kDarwinSysSigpending = 52;
constexpr std::uint64_t kDarwinSysSigaltstack = 53;
constexpr std::uint64_t kDarwinSysSigsuspend = 111;
constexpr std::uint64_t kDarwinSysSigreturn = 184;
constexpr std::uint64_t kDarwinSysPthreadKill = 328;
constexpr std::uint64_t kDarwinSysPthreadSigmask = 329;
constexpr std::uint64_t kDarwinSysSigwait = 330;
constexpr std::uint64_t kDarwinSysDisableThreadsignal = 331;
constexpr std::uint64_t kDarwinSysSigsuspendNocancel = 410;
constexpr std::uint64_t kDarwinSysSigwaitNocancel = 422;

// XNU bsd/kern/syscalls.master pipe, poll/select, kqueue, and BSD socket syscalls.
constexpr std::uint64_t kDarwinSysRecvmsg = 27;
constexpr std::uint64_t kDarwinSysSendmsg = 28;
constexpr std::uint64_t kDarwinSysRecvfrom = 29;
constexpr std::uint64_t kDarwinSysAccept = 30;
constexpr std::uint64_t kDarwinSysGetpeername = 31;
constexpr std::uint64_t kDarwinSysGetsockname = 32;
constexpr std::uint64_t kDarwinSysPipe = 42;
constexpr std::uint64_t kDarwinSysSelect = 93;
constexpr std::uint64_t kDarwinSysSocket = 97;
constexpr std::uint64_t kDarwinSysConnect = 98;
constexpr std::uint64_t kDarwinSysBind = 104;
constexpr std::uint64_t kDarwinSysSetsockopt = 105;
constexpr std::uint64_t kDarwinSysListen = 106;
constexpr std::uint64_t kDarwinSysGetsockopt = 118;
constexpr std::uint64_t kDarwinSysSendto = 133;
constexpr std::uint64_t kDarwinSysShutdown = 134;
constexpr std::uint64_t kDarwinSysSocketpair = 135;
constexpr std::uint64_t kDarwinSysPoll = 230;
constexpr std::uint64_t kDarwinSysKqueue = 362;
constexpr std::uint64_t kDarwinSysKevent = 363;
constexpr std::uint64_t kDarwinSysKevent64 = 369;
constexpr std::uint64_t kDarwinSysPselect = 394;
constexpr std::uint64_t kDarwinSysPselectNocancel = 395;
constexpr std::uint64_t kDarwinSysRecvmsgNocancel = 401;
constexpr std::uint64_t kDarwinSysSendmsgNocancel = 402;
constexpr std::uint64_t kDarwinSysRecvmsgX = 480;
constexpr std::uint64_t kDarwinSysSendmsgX = 481;
constexpr std::uint64_t kDarwinSysRecvfromNocancel = 403;
constexpr std::uint64_t kDarwinSysAcceptNocancel = 404;
constexpr std::uint64_t kDarwinSysSelectNocancel = 407;
constexpr std::uint64_t kDarwinSysConnectNocancel = 409;
constexpr std::uint64_t kDarwinSysConnectx = 447;
constexpr std::uint64_t kDarwinSysDisconnectx = 448;
constexpr std::uint64_t kDarwinSysNecpOpen = 501;
constexpr std::uint64_t kDarwinSysNecpClientAction = 502;
constexpr std::uint64_t kDarwinSysSendtoNocancel = 413;
constexpr std::uint64_t kDarwinSysPollNocancel = 417;
constexpr std::uint64_t kDarwinSysGuardedKqueueNp = 443;

// Additional core BSD syscalls used by libsqlite3, CoreFoundation, Foundation, and stock CLI tools.
constexpr std::uint64_t kDarwinSysChmod = 15;
constexpr std::uint64_t kDarwinSysChown = 16;
constexpr std::uint64_t kDarwinSysSetuid = 23;
constexpr std::uint64_t kDarwinSysChflags = 34;
constexpr std::uint64_t kDarwinSysFchflags = 35;
constexpr std::uint64_t kDarwinSysSync = 36;
constexpr std::uint64_t kDarwinSysGetlogin = 49;
constexpr std::uint64_t kDarwinSysSetlogin = 50;
constexpr std::uint64_t kDarwinSysUmask = 60;
constexpr std::uint64_t kDarwinSysSetgroups = 80;
constexpr std::uint64_t kDarwinSysGetpgrp = 81;
constexpr std::uint64_t kDarwinSysSetpgid = 82;
constexpr std::uint64_t kDarwinSysSetpriority = 96;
constexpr std::uint64_t kDarwinSysGetpriority = 100;
constexpr std::uint64_t kDarwinSysGetrusage = 117;
constexpr std::uint64_t kDarwinSysFchown = 123;
constexpr std::uint64_t kDarwinSysFchmod = 124;
constexpr std::uint64_t kDarwinSysSetreuid = 126;
constexpr std::uint64_t kDarwinSysSetregid = 127;
constexpr std::uint64_t kDarwinSysKdebugTraceString = 178;
constexpr std::uint64_t kDarwinSysKdebugTrace64 = 179;
constexpr std::uint64_t kDarwinSysKdebugTrace = 180;
constexpr std::uint64_t kDarwinSysSetgid = 181;
constexpr std::uint64_t kDarwinSysSetegid = 182;
constexpr std::uint64_t kDarwinSysSeteuid = 183;
constexpr std::uint64_t kDarwinSysMinherit = 250;
constexpr std::uint64_t kDarwinSysSetitimer = 83;
constexpr std::uint64_t kDarwinSysGetitimer = 86;
constexpr std::uint64_t kDarwinSysFlock = 131;
constexpr std::uint64_t kDarwinSysMkfifo = 132;
constexpr std::uint64_t kDarwinSysMkfifoExtended = 291;
constexpr std::uint64_t kDarwinSysSendfile = 337;
constexpr std::uint64_t kDarwinSysSetsid = 147;
constexpr std::uint64_t kDarwinSysGetpgid = 151;
constexpr std::uint64_t kDarwinSysCsops = 169;
constexpr std::uint64_t kDarwinSysCsopsAudittoken = 170;
constexpr std::uint64_t kDarwinSysPathconf = 191;
constexpr std::uint64_t kDarwinSysFpathconf = 192;
constexpr std::uint64_t kDarwinSysSetattrlist = 221;
constexpr std::uint64_t kDarwinSysExchangedata = 223;
constexpr std::uint64_t kDarwinSysFsetattrlist = 229;
constexpr std::uint64_t kDarwinSysGetxattr = 234;
constexpr std::uint64_t kDarwinSysFgetxattr = 235;
constexpr std::uint64_t kDarwinSysSetxattr = 236;
constexpr std::uint64_t kDarwinSysFsetxattr = 237;
constexpr std::uint64_t kDarwinSysRemovexattr = 238;
constexpr std::uint64_t kDarwinSysFremovexattr = 239;
constexpr std::uint64_t kDarwinSysListxattr = 240;
constexpr std::uint64_t kDarwinSysFlistxattr = 241;
constexpr std::uint64_t kDarwinSysGetsid = 310;
constexpr std::uint64_t kDarwinSysLchown = 364;
constexpr std::uint64_t kDarwinSysMlock = 203;
constexpr std::uint64_t kDarwinSysMunlock = 204;
constexpr std::uint64_t kDarwinSysSemctl = 254;
constexpr std::uint64_t kDarwinSysSemget = 255;
constexpr std::uint64_t kDarwinSysSemop = 256;
constexpr std::uint64_t kDarwinSysMsgctl = 258;
constexpr std::uint64_t kDarwinSysMsgget = 259;
constexpr std::uint64_t kDarwinSysMsgsnd = 260;
constexpr std::uint64_t kDarwinSysMsgrcv = 261;
constexpr std::uint64_t kDarwinSysShmat = 262;
constexpr std::uint64_t kDarwinSysShmctl = 263;
constexpr std::uint64_t kDarwinSysShmdt = 264;
constexpr std::uint64_t kDarwinSysShmget = 265;
constexpr std::uint64_t kDarwinSysShmOpen = 266;
constexpr std::uint64_t kDarwinSysShmUnlink = 267;
constexpr std::uint64_t kDarwinSysSemOpen = 268;
constexpr std::uint64_t kDarwinSysSemClose = 269;
constexpr std::uint64_t kDarwinSysSemUnlink = 270;
constexpr std::uint64_t kDarwinSysSemWait = 271;
constexpr std::uint64_t kDarwinSysSemTrywait = 272;
constexpr std::uint64_t kDarwinSysSemPost = 273;
constexpr std::uint64_t kDarwinSysMsgsndNocancel = 418;
constexpr std::uint64_t kDarwinSysMsgrcvNocancel = 419;
constexpr std::uint64_t kDarwinSysSemWaitNocancel = 420;
constexpr std::uint64_t kDarwinSysChmodExtended = 282;
constexpr std::uint64_t kDarwinSysFchmodExtended = 283;
constexpr std::uint64_t kDarwinSysStat64Extended = 341;
constexpr std::uint64_t kDarwinSysLstat64Extended = 342;
constexpr std::uint64_t kDarwinSysFstat64Extended = 343;
constexpr std::uint64_t kDarwinSysFsgetpath = 427;
constexpr std::uint64_t kDarwinSysFileportMakeport = 430;
constexpr std::uint64_t kDarwinSysFileportMakefd = 431;
constexpr std::uint64_t kDarwinSysGuardedOpenNp = 441;
constexpr std::uint64_t kDarwinSysGuardedCloseNp = 442;
constexpr std::uint64_t kDarwinSysChangeFdguardNp = 444;
constexpr std::uint64_t kDarwinSysClonefileat = 462;
constexpr std::uint64_t kDarwinSysFchmodat = 467;
constexpr std::uint64_t kDarwinSysFchownat = 468;
constexpr std::uint64_t kDarwinSysGuardedOpenDprotectedNp = 484;
constexpr std::uint64_t kDarwinSysGuardedWriteNp = 485;
constexpr std::uint64_t kDarwinSysGuardedPwriteNp = 486;
constexpr std::uint64_t kDarwinSysGuardedWritevNp = 487;
constexpr std::uint64_t kDarwinSysRenameatxNp = 488;
constexpr std::uint64_t kDarwinSysFclonefileat = 517;

constexpr std::uint32_t kDarwinXattrNofollow = 0x0001U;
constexpr std::uint32_t kDarwinXattrCreate = 0x0002U;
constexpr std::uint32_t kDarwinXattrReplace = 0x0004U;
constexpr std::uint32_t kDarwinXattrNosecurity = 0x0008U;
constexpr std::uint32_t kDarwinXattrNodefault = 0x0010U;
constexpr std::uint32_t kDarwinXattrShowcompression = 0x0020U;

constexpr std::uint32_t kDarwinCloneNofollow = 0x0001U;
constexpr std::uint32_t kDarwinCloneNoownercopy = 0x0002U;
constexpr std::uint32_t kDarwinCloneAcl = 0x0004U;
constexpr std::uint32_t kDarwinCloneNofollowAny = 0x0008U;

constexpr std::uint32_t kDarwinFlockLockSh = 1U;
constexpr std::uint32_t kDarwinFlockLockEx = 2U;
constexpr std::uint32_t kDarwinFlockLockNb = 4U;
constexpr std::uint32_t kDarwinFlockLockUn = 8U;

constexpr std::uint32_t kDarwinRenameSeclude = 0x00000001U;
constexpr std::uint32_t kDarwinRenameSwap = 0x00000002U;
constexpr std::uint32_t kDarwinRenameExcl = 0x00000004U;
constexpr std::uint32_t kDarwinRenameNofollowAny = 0x00000010U;
constexpr std::uint64_t kDarwinSysWait4 = 7;
constexpr std::uint64_t kDarwinSysWaitid = 173;
constexpr std::uint64_t kDarwinSysPosixSpawn = 244;
constexpr std::uint64_t kDarwinSysGettid = 286;
constexpr std::uint64_t kDarwinSysPsynchRwLongrdlock = 297;
constexpr std::uint64_t kDarwinSysPsynchRwYieldwrlock = 298;
constexpr std::uint64_t kDarwinSysPsynchRwDowngrade = 299;
constexpr std::uint64_t kDarwinSysPsynchRwUpgrade = 300;
constexpr std::uint64_t kDarwinSysPsynchMutexwait = 301;
constexpr std::uint64_t kDarwinSysPsynchMutexdrop = 302;
constexpr std::uint64_t kDarwinSysPsynchCvbroad = 303;
constexpr std::uint64_t kDarwinSysPsynchCvsignal = 304;
constexpr std::uint64_t kDarwinSysPsynchCvwait = 305;
constexpr std::uint64_t kDarwinSysPsynchRwRdlock = 306;
constexpr std::uint64_t kDarwinSysPsynchRwWrlock = 307;
constexpr std::uint64_t kDarwinSysPsynchRwUnlock = 308;
constexpr std::uint64_t kDarwinSysPsynchRwUnlock2 = 309;
constexpr std::uint64_t kDarwinSysPsynchCvclrprepost = 312;
constexpr std::uint64_t kDarwinSysAuditon = 351;
constexpr std::uint64_t kDarwinSysGetauid = 353;
constexpr std::uint64_t kDarwinSysGetauditAddr = 357;
constexpr std::uint64_t kDarwinSysWait4Nocancel = 400;
constexpr std::uint64_t kDarwinSysWaitidNocancel = 416;
constexpr std::uint64_t kDarwinSysAuditSessionSelf = 428;
constexpr std::uint64_t kDarwinSysCsrctl = 483;

constexpr std::uint32_t kDarwinGuardClose = 1U << 0;
constexpr std::uint32_t kDarwinGuardDup = 1U << 1;
constexpr std::uint32_t kDarwinGuardSocketIpc = 1U << 2;
constexpr std::uint32_t kDarwinGuardFileport = 1U << 3;
constexpr std::uint32_t kDarwinGuardWrite = 1U << 4;
constexpr std::uint32_t kDarwinGuardAll = 0x1fU;

constexpr std::int32_t kDarwinFcntlGetlk = 7;
constexpr std::int32_t kDarwinFcntlSetlk = 8;
constexpr std::int32_t kDarwinFcntlSetlkw = 9;
constexpr std::int32_t kDarwinFcntlSetlkwTimeout = 10;
constexpr std::int32_t kDarwinFcntlPreallocate = 42;
constexpr std::int32_t kDarwinFcntlSetsize = 43;
constexpr std::int32_t kDarwinFcntlRdadvise = 44;
constexpr std::int32_t kDarwinFcntlRdahead = 45;
constexpr std::int32_t kDarwinFcntlNocache = 48;
constexpr std::int32_t kDarwinFcntlLog2phys = 49;
constexpr std::int32_t kDarwinFcntlFullfsync = 51;
constexpr std::int32_t kDarwinFcntlGetProtectionClass = 63;
constexpr std::int32_t kDarwinFcntlSetProtectionClass = 64;
constexpr std::int32_t kDarwinFcntlLog2physExt = 65;
constexpr std::int32_t kDarwinFcntlGetlkpid = 66;
constexpr std::int32_t kDarwinFcntlSingleWriter = 76;
constexpr std::int32_t kDarwinFcntlBarrierfsync = 85;
constexpr std::int32_t kDarwinFcntlOfdSetlk = 90;
constexpr std::int32_t kDarwinFcntlOfdSetlkw = 91;
constexpr std::int32_t kDarwinFcntlOfdGetlk = 92;
constexpr std::int32_t kDarwinFcntlOfdSetlkwTimeout = 93;
constexpr std::int32_t kDarwinFcntlPunchhole = 99;
constexpr std::int32_t kDarwinFcntlTrimActiveFile = 100;
constexpr std::int32_t kDarwinFcntlSpeculativeRead = 101;
constexpr std::int32_t kDarwinFcntlNocacheExt = 112;
constexpr std::uint32_t kDarwinFcntlGetown = 5;              // F_GETOWN
constexpr std::uint32_t kDarwinFcntlSetown = 6;              // F_SETOWN
constexpr std::uint32_t kDarwinFcntlFlushData = 40;          // F_FLUSH_DATA
constexpr std::uint32_t kDarwinFcntlChkclean = 41;           // F_CHKCLEAN
constexpr std::uint32_t kDarwinFcntlGlobalNocache = 55;      // F_GLOBAL_NOCACHE
constexpr std::uint32_t kDarwinFcntlAddsigs = 59;            // F_ADDSIGS
constexpr std::uint32_t kDarwinFcntlAddfilesigs = 61;        // F_ADDFILESIGS
constexpr std::uint32_t kDarwinFcntlGetcodedir = 72;         // F_GETCODEDIR
constexpr std::uint32_t kDarwinFcntlGetprotectionlevel = 77; // F_GETPROTECTIONLEVEL
constexpr std::uint32_t kDarwinFcntlGetsigsinfo = 105;       // F_GETSIGSINFO

// XNU bsd/sys/poll.h
constexpr std::int16_t kDarwinPollIn = 0x0001;
constexpr std::int16_t kDarwinPollPri = 0x0002;
constexpr std::int16_t kDarwinPollOut = 0x0004;
constexpr std::int16_t kDarwinPollErr = 0x0008;
constexpr std::int16_t kDarwinPollHup = 0x0010;
constexpr std::int16_t kDarwinPollNval = 0x0020;
constexpr std::int16_t kDarwinPollRdnorm = 0x0040;
constexpr std::int16_t kDarwinPollRdband = 0x0080;
constexpr std::int16_t kDarwinPollWrband = 0x0100;

// XNU bsd/sys/event.h
constexpr std::int16_t kDarwinEvfiltRead = -1;
constexpr std::int16_t kDarwinEvfiltWrite = -2;
constexpr std::int16_t kDarwinEvfiltAio = -3;
constexpr std::int16_t kDarwinEvfiltVnode = -4;
constexpr std::int16_t kDarwinEvfiltProc = -5;
constexpr std::int16_t kDarwinEvfiltSignal = -6;
constexpr std::int16_t kDarwinEvfiltTimer = -7;
constexpr std::int16_t kDarwinEvfiltFs = -9;
constexpr std::int16_t kDarwinEvfiltUser = -10;
constexpr std::int16_t kDarwinEvfiltVm = -12;
constexpr std::int16_t kDarwinEvfiltSock = -13;
constexpr std::int16_t kDarwinEvfiltMemorystatus = -14;
constexpr std::int16_t kDarwinEvfiltExcept = -15;

constexpr std::uint32_t kDarwinNoteDelete = 0x00000001U;
constexpr std::uint32_t kDarwinNoteWrite = 0x00000002U;
constexpr std::uint32_t kDarwinNoteExtend = 0x00000004U;
constexpr std::uint32_t kDarwinNoteAttrib = 0x00000008U;
constexpr std::uint32_t kDarwinNoteLink = 0x00000010U;
constexpr std::uint32_t kDarwinNoteRename = 0x00000020U;
constexpr std::uint32_t kDarwinNoteRevoke = 0x00000040U;

constexpr std::uint32_t kDarwinNoteExit = 0x80000000U;
constexpr std::uint32_t kDarwinNoteFork = 0x40000000U;
constexpr std::uint32_t kDarwinNoteExec = 0x20000000U;
constexpr std::uint32_t kDarwinNoteExitStatus = 0x04000000U;
constexpr std::uint32_t kDarwinNoteConnreset = 0x00000001U;
constexpr std::uint32_t kDarwinNoteReadclosed = 0x00000002U;
constexpr std::uint32_t kDarwinNoteWriteclosed = 0x00000004U;
constexpr std::uint32_t kDarwinNoteTimeout = 0x00000008U;
constexpr std::uint32_t kDarwinNoteConnected = 0x00000800U;
constexpr std::uint32_t kDarwinNoteDisconnected = 0x00001000U;
constexpr std::uint32_t kDarwinNoteConninfoUpdated = 0x00002000U;
constexpr std::uint32_t kDarwinEvfiltSockLevelMask =
    kDarwinNoteReadclosed | kDarwinNoteWriteclosed | kDarwinNoteConnected | kDarwinNoteDisconnected;
constexpr std::uint32_t kDarwinSockevConnected = 0x00000001U;
constexpr std::uint32_t kDarwinSockevDisconnected = 0x00000002U;
constexpr std::uint16_t kDarwinEvAdd = 0x0001;
constexpr std::uint16_t kDarwinEvDelete = 0x0002;
constexpr std::uint16_t kDarwinEvEnable = 0x0004;
constexpr std::uint16_t kDarwinEvDisable = 0x0008;
constexpr std::uint16_t kDarwinEvOneshot = 0x0010;
constexpr std::uint16_t kDarwinEvClear = 0x0020;
constexpr std::uint16_t kDarwinEvReceipt = 0x0040;
constexpr std::uint16_t kDarwinEvDispatch = 0x0080;
constexpr std::uint16_t kDarwinEvFlag0 = 0x1000;
constexpr std::uint16_t kDarwinEvError = 0x4000;
constexpr std::uint16_t kDarwinEvEof = 0x8000;
constexpr std::uint16_t kDarwinEvSysflags = 0xf000;

// XNU bsd/sys/aio.h & bsd/sys/signal.h (sigevent)
constexpr std::uint32_t kDarwinAioAlldone = 1;
constexpr std::uint32_t kDarwinAioCanceled = 2;
constexpr std::uint32_t kDarwinAioNotcanceled = 4;
constexpr std::int32_t kDarwinLioNop = 0;
constexpr std::int32_t kDarwinLioRead = 1;
constexpr std::int32_t kDarwinLioWrite = 2;
constexpr std::int32_t kDarwinLioNowait = 1;
constexpr std::int32_t kDarwinLioWait = 2;
constexpr std::int32_t kDarwinAioListioMax = 16;
constexpr std::int32_t kDarwinAioProcessMax = 16; // CONFIG_AIO_PROCESS_MAX (MacOSX medium)
constexpr std::int32_t kDarwinAioMax = 90;        // CONFIG_AIO_MAX (MacOSX medium)
constexpr std::int32_t kDarwinAioThreads = 4;     // CONFIG_AIO_THREAD_COUNT (MacOSX medium)
constexpr std::int32_t kDarwinSigevNone = 0;
constexpr std::int32_t kDarwinSigevSignal = 1;
constexpr std::int32_t kDarwinSigevThread = 3;
constexpr std::int32_t kDarwinSigevKevent = 4;

// XNU bsd/sys/persona.h
constexpr std::uint32_t kDarwinPersonaInfoV1 = 1;
constexpr std::uint32_t kDarwinPersonaInfoV2 = 2;
constexpr std::size_t kDarwinPersonaInfoV1Size = 344;
constexpr std::size_t kDarwinPersonaInfoV2Size = 348;
constexpr std::int32_t kDarwinPersonaDefault = 5;
constexpr std::uint32_t kDarwinPersonaOpAlloc = 1;
constexpr std::uint32_t kDarwinPersonaOpPalloc = 2;
constexpr std::uint32_t kDarwinPersonaOpDealloc = 3;
constexpr std::uint32_t kDarwinPersonaOpGet = 4;
constexpr std::uint32_t kDarwinPersonaOpInfo = 5;
constexpr std::uint32_t kDarwinPersonaOpPidinfo = 6;
constexpr std::uint32_t kDarwinPersonaOpFind = 7;
constexpr std::uint32_t kDarwinPersonaOpGetpath = 8;
constexpr std::uint32_t kDarwinPersonaOpFindByType = 9;

// XNU osfmk/mach/coalition.h & bsd/sys/coalition_private.h
constexpr std::uint32_t kDarwinCoalitionInfoResourceUsage = 1;
constexpr std::uint32_t kDarwinCoalitionInfoSetName = 2;
constexpr std::uint32_t kDarwinCoalitionInfoSetEfficiency = 3;
constexpr std::uint32_t kDarwinCoalitionInfoGetDebugInfo = 4;
constexpr std::size_t kDarwinCoalitionResourceUsageSize = 360;
constexpr std::size_t kDarwinCoalitionDebugInfoSize = 32;

// XNU bsd/sys/resource.h & resource_private.h (iopolicysys, proc_rlimit_control)
constexpr std::int32_t kDarwinIopolCmdGet = 1;
constexpr std::int32_t kDarwinIopolCmdSet = 2;
constexpr std::int32_t kDarwinIopolScopeProcess = 0;
constexpr std::int32_t kDarwinIopolScopeThread = 1;
constexpr std::int32_t kDarwinIopolScopeDarwinBg = 2;
constexpr std::int32_t kDarwinIopolTypeDisk = 0;
constexpr std::int32_t kDarwinIopolDefault = 0;
constexpr std::int32_t kDarwinIopolImportant = 1;
constexpr std::int32_t kDarwinIopolPassive = 2;
constexpr std::int32_t kDarwinIopolThrottle = 3;
constexpr std::int32_t kDarwinIopolUtility = 4;
constexpr std::int32_t kDarwinIopolStandard = 5;
constexpr std::int32_t kDarwinRlimitWakeupsMonitor = 1;
constexpr std::int32_t kDarwinRlimitCpuUsageMonitor = 2;
constexpr std::int32_t kDarwinRlimitThreadCpulimits = 3;
constexpr std::int32_t kDarwinRlimitFootprintInterval = 4;
constexpr std::uint32_t kDarwinOpenDpAuthenticate = 0x0004U;

// XNU bsd/sys/kern_memorystatus.h, process_policy.h, fsctl.h
constexpr std::uint32_t kDarwinMemstatCmdSetFreezable = 18;
constexpr std::uint32_t kDarwinMemstatCmdGetFreezable = 19;
constexpr std::uint32_t kDarwinMemstatCmdGetFrozen = 24;
constexpr std::int32_t kDarwinProcPolicyScopeProcess = 1;
constexpr std::int32_t kDarwinProcPolicyScopeThread = 2;
constexpr std::int32_t kDarwinProcPolicyActionApply = 1;
constexpr std::int32_t kDarwinProcPolicyActionRestore = 2;
constexpr std::int32_t kDarwinProcPolicyActionEnable = 5;
constexpr std::int32_t kDarwinProcPolicyActionSet = 10;
constexpr std::int32_t kDarwinProcPolicyActionGet = 11;
constexpr std::int32_t kDarwinProcPolicyBackground = 1;
constexpr std::int32_t kDarwinProcPolicyHardwareAccess = 2;
constexpr std::int32_t kDarwinProcPolicyResourceStarvation = 3;
constexpr std::int32_t kDarwinProcPolicyResourceUsage = 4;
constexpr std::int32_t kDarwinProcPolicyNoSmt = 8;
constexpr std::int32_t kDarwinProcPolicyTecs = 9;
constexpr std::int32_t kDarwinProcPolicyRusageCpu = 3;
constexpr std::uint32_t kDarwinFsiocSyncVolume = 0x80044101U;
constexpr std::uint32_t kDarwinFsiocFdOnlyOpenOnce = 0xc0044115U;

// XNU osfmk/kern/ledger.h, bsd/sys/timex.h, bsd/net/necp.h
constexpr std::int32_t kDarwinLedgerInfo = 0;
constexpr std::int32_t kDarwinLedgerEntryInfo = 1;
constexpr std::int32_t kDarwinLedgerTemplateInfo = 2;
constexpr std::int32_t kDarwinLedgerLimit = 3;
constexpr std::int32_t kDarwinLedgerEntryInfoV2 = 4;
constexpr std::size_t kDarwinLedgerInfoSize = 48;
constexpr std::size_t kDarwinLedgerTemplateInfoSize = 96;
constexpr std::size_t kDarwinLedgerEntryInfoSize = 48;
constexpr std::size_t kDarwinLedgerEntryInfoV2Size = 88;
constexpr std::size_t kDarwinNtptimeval64Size = 48;
constexpr std::size_t kDarwinTimex64Size = 136;
constexpr std::size_t kDarwinNecpAggregateResultSize = 688;
constexpr std::int32_t kDarwinPtTraceMe = 0;
constexpr std::int32_t kDarwinPtAttach = 10;
constexpr std::int32_t kDarwinPtDetach = 11;
constexpr std::int32_t kDarwinPtSigexc = 12;
constexpr std::int32_t kDarwinPtAttachexc = 14;
constexpr std::int32_t kDarwinPtForceQuota = 30;
constexpr std::int32_t kDarwinPtDenyAttach = 31;
constexpr std::uint32_t kDarwinSfiProcessSetManaged = 1U;
constexpr std::uint32_t kDarwinSfiProcessSetUnmanaged = 2U;
constexpr std::uint32_t kDarwinSfiCtlSetWindow = 1U;
constexpr std::uint32_t kDarwinSfiCtlGetWindow = 2U;
constexpr std::uint32_t kDarwinSfiCtlSetClassOfftime = 3U;
constexpr std::uint32_t kDarwinSfiCtlGetClassOfftime = 4U;
constexpr std::uint32_t kDarwinSfiPidctlSetFlags = 1U;
constexpr std::uint32_t kDarwinSfiPidctlGetFlags = 2U;
constexpr std::size_t kDarwinNetQosParamSize = 16;
constexpr std::size_t kDarwinStatLegacySize = 120;
constexpr std::size_t kDarwinStatfsLegacySize = 336;
constexpr std::uint32_t kDarwinNoteTrigger = 0x01000000U;
constexpr std::uint32_t kDarwinNoteFfAnd = 0x40000000U;
constexpr std::uint32_t kDarwinNoteFfOr = 0x80000000U;
constexpr std::uint32_t kDarwinNoteFfCopy = 0xc0000000U;
constexpr std::uint32_t kDarwinNoteFfCtrlMask = 0xc0000000U;
constexpr std::uint32_t kDarwinNoteFfFlagsMask = 0x00ffffffU;
constexpr std::uint32_t kDarwinNoteSeconds = 0x00000001U;
constexpr std::uint32_t kDarwinNoteUseconds = 0x00000002U;
constexpr std::uint32_t kDarwinNoteNseconds = 0x00000004U;
constexpr std::uint32_t kDarwinNoteAbsolute = 0x00000008U;
constexpr std::uint32_t kDarwinNoteMachtime = 0x00000100U;

// XNU bsd/sys/socket.h, netinet/in.h, netinet/tcp.h, netinet6/in6.h
constexpr std::int32_t kDarwinAfUnspec = 0;
constexpr std::int32_t kDarwinAfUnix = 1;
constexpr std::int32_t kDarwinAfInet = 2;
constexpr std::int32_t kDarwinAfInet6 = 30;
constexpr std::int32_t kDarwinSockStream = 1;
constexpr std::int32_t kDarwinSockDgram = 2;
constexpr std::int32_t kDarwinSolSocket = 0xffff;
constexpr std::int32_t kDarwinIpprotoIp = 0;
constexpr std::int32_t kDarwinIpprotoTcp = 6;
constexpr std::int32_t kDarwinIpprotoUdp = 17;
constexpr std::int32_t kDarwinIpprotoIpv6 = 41;
constexpr std::int32_t kDarwinSoAcceptconn = 0x0002;
constexpr std::int32_t kDarwinSoReuseaddr = 0x0004;
constexpr std::int32_t kDarwinSoKeepalive = 0x0008;
constexpr std::int32_t kDarwinSoBroadcast = 0x0020;
constexpr std::int32_t kDarwinSoLinger = 0x0080;
constexpr std::int32_t kDarwinSoLingerSec = 0x1080;
constexpr std::int32_t kDarwinSoReuseport = 0x0200;
constexpr std::int32_t kDarwinSoSndbuf = 0x1001;
constexpr std::int32_t kDarwinSoRcvbuf = 0x1002;
constexpr std::int32_t kDarwinSoSndtimeo = 0x1005;
constexpr std::int32_t kDarwinSoRcvtimeo = 0x1006;
constexpr std::int32_t kDarwinSoError = 0x1007;
constexpr std::int32_t kDarwinSoType = 0x1008;
constexpr std::int32_t kDarwinSoNread = 0x1020;
constexpr std::int32_t kDarwinSoNosigpipe = 0x1022;
constexpr std::int32_t kDarwinSolLocal = 0;
constexpr std::int32_t kDarwinLocalPeercred = 1;
constexpr std::int32_t kDarwinLocalPeerpid = 2;
constexpr std::int32_t kDarwinLocalPeerepid = 3;
constexpr std::int32_t kDarwinLocalPeeruuid = 4;
constexpr std::int32_t kDarwinLocalPeereuuid = 5;
constexpr std::int32_t kDarwinLocalPeertoken = 6;
constexpr std::int32_t kDarwinTcpNodelay = 1;
constexpr std::int32_t kDarwinIpv6V6only = 27;
constexpr std::int32_t kDarwinShutRd = 0;
constexpr std::int32_t kDarwinShutWr = 1;
constexpr std::int32_t kDarwinShutRdwr = 2;
constexpr std::uint32_t kDarwinMsgOob = 0x0001;
constexpr std::uint32_t kDarwinMsgPeek = 0x0002;
constexpr std::uint32_t kDarwinMsgTrunc = 0x0010;
constexpr std::uint32_t kDarwinMsgCtrunc = 0x0020;
constexpr std::uint32_t kDarwinMsgWaitall = 0x0040;
constexpr std::uint32_t kDarwinMsgDontwait = 0x0080;
constexpr std::uint32_t kDarwinMsgNbio = 0x20000;
constexpr std::uint32_t kDarwinMsgSkipcfil = 0x40000;
constexpr std::uint32_t kDarwinMsgNosignal = 0x80000;
constexpr std::int32_t kDarwinScmRights = 1;

// XNU bsd/sys/signal.h signal numbers, masks, flags, and ucontext constants.
constexpr std::uint32_t kDarwinNsig = 32;
constexpr std::uint32_t kDarwinSighup = 1;
constexpr std::uint32_t kDarwinSigint = 2;
constexpr std::uint32_t kDarwinSigquit = 3;
constexpr std::uint32_t kDarwinSigill = 4;
constexpr std::uint32_t kDarwinSigtrap = 5;
constexpr std::uint32_t kDarwinSigabrt = 6;
constexpr std::uint32_t kDarwinSigemt = 7;
constexpr std::uint32_t kDarwinSigfpe = 8;
constexpr std::uint32_t kDarwinSigkill = 9;
constexpr std::uint32_t kDarwinSigbus = 10;
constexpr std::uint32_t kDarwinSigsegv = 11;
constexpr std::uint32_t kDarwinSigsys = 12;
constexpr std::uint32_t kDarwinSigpipe = 13;
constexpr std::uint32_t kDarwinSigalrm = 14;
constexpr std::uint32_t kDarwinSigterm = 15;
constexpr std::uint32_t kDarwinSigurg = 16;
constexpr std::uint32_t kDarwinSigstop = 17;
constexpr std::uint32_t kDarwinSigtstp = 18;
constexpr std::uint32_t kDarwinSigcont = 19;
constexpr std::uint32_t kDarwinSigchld = 20;
constexpr std::uint32_t kDarwinSigttin = 21;
constexpr std::uint32_t kDarwinSigttou = 22;
constexpr std::uint32_t kDarwinSigio = 23;
constexpr std::uint32_t kDarwinSigxcpu = 24;
constexpr std::uint32_t kDarwinSigxfsz = 25;
constexpr std::uint32_t kDarwinSigvtalrm = 26;
constexpr std::uint32_t kDarwinSigprof = 27;
constexpr std::uint32_t kDarwinSigwinch = 28;
constexpr std::uint32_t kDarwinSiginfo = 29;
constexpr std::uint32_t kDarwinSigusr1 = 30;
constexpr std::uint32_t kDarwinSigusr2 = 31;

constexpr std::uint64_t kDarwinSigDfl = 0;
constexpr std::uint64_t kDarwinSigIgn = 1;

constexpr std::uint32_t kDarwinSigBlock = 1;
constexpr std::uint32_t kDarwinSigUnblock = 2;
constexpr std::uint32_t kDarwinSigSetmask = 3;

constexpr std::uint32_t kDarwinSaOnstack = 0x0001;
constexpr std::uint32_t kDarwinSaRestart = 0x0002;
constexpr std::uint32_t kDarwinSaResethand = 0x0004;
constexpr std::uint32_t kDarwinSaNocldstop = 0x0008;
constexpr std::uint32_t kDarwinSaNodefer = 0x0010;
constexpr std::uint32_t kDarwinSaNocldwait = 0x0020;
constexpr std::uint32_t kDarwinSaSiginfo = 0x0040;
constexpr std::uint32_t kDarwinSaValidateSigreturn = 0x0400;
constexpr std::uint32_t kDarwinSaUserspaceMask =
    kDarwinSaOnstack | kDarwinSaRestart | kDarwinSaResethand | kDarwinSaNocldstop |
    kDarwinSaNodefer | kDarwinSaNocldwait | kDarwinSaSiginfo;

constexpr std::uint32_t kDarwinSsOnstack = 0x0001;
constexpr std::uint32_t kDarwinSsDisable = 0x0004;
constexpr std::uint64_t kDarwinOldMinSigStkSz = 8192;
constexpr std::uint64_t kDarwinMinSigStkSz = 32768;

constexpr std::uint32_t kDarwinUcTrad = 1;
constexpr std::uint32_t kDarwinUcFlavor = 30;
constexpr std::uint32_t kDarwinUcSetAltStack = 0x40000000U;
constexpr std::uint32_t kDarwinUcResetAltStack = 0x80000000U;
constexpr std::uint32_t kDarwinUcFlavorSize64 = 816;
constexpr std::uint32_t kDarwinSiUser = 0x10001U;

constexpr std::uint32_t kDarwinErrnoEperm = 1;
constexpr std::uint32_t kDarwinErrnoEnoent = 2;
constexpr std::uint32_t kDarwinErrnoEsrch = 3;
constexpr std::uint32_t kDarwinErrnoEintr = 4;
constexpr std::uint32_t kDarwinErrnoEio = 5;
constexpr std::uint32_t kDarwinErrnoEnxio = 6;
constexpr std::uint32_t kDarwinErrnoEnoexec = 8;
constexpr std::uint32_t kDarwinErrnoEbadf = 9;
constexpr std::uint32_t kDarwinErrnoEchild = 10;
constexpr std::uint32_t kDarwinErrnoEnomem = 12;
constexpr std::uint32_t kDarwinErrnoEacces = 13;
constexpr std::uint32_t kDarwinErrnoEbusy = 16;
constexpr std::uint32_t kDarwinErrnoEexist = 17;
constexpr std::uint32_t kDarwinErrnoEnotdir = 20;
constexpr std::uint32_t kDarwinErrnoEisdir = 21;
constexpr std::uint32_t kDarwinErrnoEinval = 22;
constexpr std::uint32_t kDarwinErrnoEmfile = 24;
constexpr std::uint32_t kDarwinErrnoEfbig = 27;
constexpr std::uint32_t kDarwinErrnoEnospc = 28;
constexpr std::uint32_t kDarwinErrnoEspipe = 29;
constexpr std::uint32_t kDarwinErrnoErofs = 30;
constexpr std::uint32_t kDarwinErrnoEpipe = 32;
constexpr std::uint32_t kDarwinErrnoEagain = 35;
constexpr std::uint32_t kDarwinErrnoEinprogress = 36;
constexpr std::uint32_t kDarwinErrnoEnotsock = 38;
constexpr std::uint32_t kDarwinErrnoEdestaddrreq = 39;
constexpr std::uint32_t kDarwinErrnoEmsgsize = 40;
constexpr std::uint32_t kDarwinErrnoEprototype = 41;
constexpr std::uint32_t kDarwinErrnoEnoprotoopt = 42;
constexpr std::uint32_t kDarwinErrnoEprotonosupport = 43;
constexpr std::uint32_t kDarwinErrnoEsocktnosupport = 44;
constexpr std::uint32_t kDarwinErrnoEafnosupport = 47;
constexpr std::uint32_t kDarwinErrnoEaddrinuse = 48;
constexpr std::uint32_t kDarwinErrnoEaddrnotavail = 49;
constexpr std::uint32_t kDarwinErrnoEnetdown = 50;
constexpr std::uint32_t kDarwinErrnoEnetunreach = 51;
constexpr std::uint32_t kDarwinErrnoEconnaborted = 53;
constexpr std::uint32_t kDarwinErrnoEconnreset = 54;
constexpr std::uint32_t kDarwinErrnoEnobufs = 55;
constexpr std::uint32_t kDarwinErrnoEisconn = 56;
constexpr std::uint32_t kDarwinErrnoEnotconn = 57;
constexpr std::uint32_t kDarwinErrnoEshutdown = 58;
constexpr std::uint32_t kDarwinErrnoEconnrefused = 61;
constexpr std::uint32_t kDarwinErrnoEnoattr = 93;
constexpr std::uint32_t kDarwinErrnoEcanceled = 89;
constexpr std::uint32_t kDarwinErrnoEopnotsupp = 102;
constexpr std::uint32_t kDarwinErrnoEnametoolong = 63;
constexpr std::uint32_t kDarwinErrnoEtimedout = 60;
constexpr std::uint32_t kDarwinErrnoEoverflow = 84;
constexpr std::uint32_t kDarwinErrnoEdom = 33;
constexpr std::uint32_t kDarwinErrnoErange = 34;
constexpr std::uint32_t kDarwinErrnoEalready = 37;
constexpr std::uint32_t kDarwinErrnoEownerdead = 105;
constexpr std::uint32_t kDarwinErrnoEqfull = 106;
constexpr std::uint32_t kDarwinErrnoEnotty = 25;
constexpr std::uint32_t kDarwinErrnoEfault = 14;
constexpr std::uint32_t kDarwinErrnoEnosys = 78;
constexpr std::uint32_t kDarwinErrnoEnotsup = 45;

// Synthetic POSIX credentials for a translated process: an ordinary,
// non-setugid macOS login user (uid 501, gid 20 "staff") whose parent is
// launchd (pid 1). These never reflect host credentials or host process
// ancestry, and they do not imply set*id, fork, or exec support.
constexpr std::uint32_t kDarwinSyntheticUserId = 501;
constexpr std::uint32_t kDarwinSyntheticGroupId = 20;
constexpr std::uint32_t kDarwinSyntheticParentProcessId = 1;
constexpr std::uint32_t kA64PstateCarry = 1u << 29;

// XNU bsd/sys/mman.h, kept separate from host OS mmap flags.
constexpr std::uint32_t kDarwinMapShared = 0x0001;
constexpr std::uint32_t kDarwinMapPrivate = 0x0002;
constexpr std::uint32_t kDarwinMapFixed = 0x0010;
constexpr std::uint32_t kDarwinMapNoextend = 0x0100;
constexpr std::uint32_t kDarwinMapHassemaphore = 0x0200;
constexpr std::uint32_t kDarwinMapNocache = 0x0400;
constexpr std::uint32_t kDarwinMapJit = 0x0800;
constexpr std::uint32_t kDarwinMapAnonymous = 0x1000;
constexpr std::uint32_t kDarwinMapResilientCodesign = 0x2000;
constexpr std::uint32_t kDarwinMapResilientMedia = 0x4000;
constexpr std::uint32_t kDarwinMapUnix03 = 0x40000;
constexpr std::uint32_t kDarwinMsAsync = 0x0001;
constexpr std::uint32_t kDarwinMsInvalidate = 0x0002;
constexpr std::uint32_t kDarwinMsKillPages = 0x0004;
constexpr std::uint32_t kDarwinMsDeactivate = 0x0008;
constexpr std::uint32_t kDarwinMsSync = 0x0010;
// XNU bsd/sys/mman.h. Advice is an int; mincore returns one byte per page.
constexpr std::uint32_t kDarwinMadvNormal = 0;
constexpr std::uint32_t kDarwinMadvRandom = 1;
constexpr std::uint32_t kDarwinMadvSequential = 2;
constexpr std::uint32_t kDarwinMadvWillNeed = 3;
constexpr std::uint32_t kDarwinMadvDontNeed = 4;
constexpr std::uint32_t kDarwinMadvFree = 5;
constexpr std::uint32_t kDarwinMadvZeroWiredPages = 6;
constexpr std::uint32_t kDarwinMadvFreeReusable = 7;
constexpr std::uint32_t kDarwinMadvFreeReuse = 8;
constexpr std::uint32_t kDarwinMadvCanReuse = 9;
constexpr std::uint32_t kDarwinMadvPageout = 10;
constexpr std::uint32_t kDarwinMadvZero = 11;
constexpr std::uint8_t kDarwinMincoreIncore = 0x01;
constexpr std::uint8_t kDarwinMincoreReferenced = 0x02;
constexpr std::uint8_t kDarwinMincoreModified = 0x04;
constexpr std::uint8_t kDarwinMincoreCopied = 0x40;
constexpr std::uint8_t kDarwinMincoreAnonymous = 0x80;
constexpr std::size_t kDarwinMincoreMaxPages = 64 * 1024;

class MachContext;
struct MachThreadIdentity;

// A native-dyld scheduler can start libpthread's registered ARM64 veneer and
// retire the calling worker. Standalone syscall dispatch has no CPU table.
class GuestPthreadServices {
public:
    virtual ~GuestPthreadServices() = default;
    [[nodiscard]] virtual std::uint32_t create_pthread(const CpuState& args, MachThreadIdentity caller) = 0;
    [[nodiscard]] virtual std::uint32_t terminate_pthread(const CpuState& args, MachThreadIdentity caller) = 0;
};

struct HostWriteResult {
    std::uint64_t bytes_written{};
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

struct HostReadResult {
    std::uint64_t bytes_read{};
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

struct HostOpenResult {
    std::int32_t descriptor{};
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

struct HostDirectoryChangeResult {
    std::uint32_t error{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

struct HostPathOperationResult {
    std::uint32_t error{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

struct HostDescriptorPathResult {
    std::string path;
    std::uint32_t error{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

struct HostDirectoryEntry {
    std::uint64_t inode{};
    std::uint64_t seek_offset{};
    std::uint8_t type{}; // Darwin DT_*: unknown=0, directory=4, regular=8, symlink=10.
    std::string name;
};

struct HostDirectoryReadResult {
    std::vector<HostDirectoryEntry> entries;
    std::int64_t base_offset{}; // Directory position before this read.
    bool end_of_directory{};
    std::uint32_t error{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

// Entropy is all-or-nothing: on success every requested byte was filled.
struct HostEntropyResult {
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Host wall-clock time for gettimeofday(2): seconds and microseconds since
// the Unix epoch. A successful result always has microseconds below one
// million; the dispatcher treats anything else as a host contract violation.
struct HostWallClockResult {
    std::int64_t seconds{};
    std::uint32_t microseconds{};
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Host view of one resource limit of the translated process for
// getrlimit(2), as proc_limitget reports it: the soft limit (rlim_cur) and
// the hard limit (rlim_max), with kDarwinRlimInfinity for an unlimited
// resource. A successful result never has a soft limit above its hard limit
// or either limit above RLIM_INFINITY; the dispatcher treats anything else
// as a host contract violation rather than copying it out.
struct HostResourceLimitResult {
    std::uint64_t soft_limit{};
    std::uint64_t hard_limit{};
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Outcome of committing new soft and hard limits for one resource of the
// translated process for setrlimit(2), as dosetrlimit's resource-specific
// step and proc_limitupdate do together. The dispatcher has already checked
// the request against the current limits, so the host only reports a failure
// of the resource-specific effect (for example growing the stack mapping for
// RLIMIT_STACK). On error the previous limits stay in effect.
struct HostSetResourceLimitResult {
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Outcome of releasing a guest descriptor for close(2). There is no byte
// count; as in XNU, an error other than EBADF may still have released fd,
// so the dispatcher reports it once and never retries the close.
struct HostCloseResult {
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Outcome of duplicating guest descriptor fd for dup(2), as fdalloc and
// finishdup do together: the lowest free descriptor at or above 0 and below
// the soft RLIMIT_NOFILE limit now names the same open file description as
// fd, with its own close-on-exec flag clear. EBADF reports an fd the guest
// does not have open and EMFILE a full descriptor table; on error no
// descriptor was allocated. A successful result is never negative and never
// fd itself; the dispatcher treats anything else as a host contract
// violation rather than handing it to the guest.
struct HostDuplicateResult {
    std::int32_t descriptor{};
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// A struct stat64 timestamp: seconds and nanoseconds since the Unix epoch.
struct DarwinTimespec {
    std::int64_t seconds{};
    std::int64_t nanoseconds{};
};

// Guest-visible metadata for fstat64(2). The dispatcher, not the host,
// encodes the 144-byte arm64 struct stat64, so no host stat layout ever
// reaches the guest. Ownership is the translated process's synthetic view,
// never host credentials. st_gen and the spare fields are not represented;
// the dispatcher always reports them as zero.
struct HostFileStatus {
    std::int32_t device{};              // st_dev
    std::uint16_t mode{};               // st_mode: S_IF* type plus permission bits
    std::uint16_t link_count{};         // st_nlink
    std::uint64_t inode{};              // st_ino
    std::uint32_t user_id{};            // st_uid
    std::uint32_t group_id{};           // st_gid
    std::int32_t special_device{};      // st_rdev
    DarwinTimespec access_time{};       // st_atimespec
    DarwinTimespec modification_time{}; // st_mtimespec
    DarwinTimespec change_time{};       // st_ctimespec
    DarwinTimespec birth_time{};        // st_birthtimespec
    std::int64_t size{};                // st_size
    std::int64_t blocks{};              // st_blocks
    std::int32_t block_size{};          // st_blksize
    std::uint32_t flags{};              // st_flags
};

// Outcome of describing guest descriptor fd for fstat64(2). A successful
// status names one S_IF* file type in mode and keeps every nanosecond field
// in [0, 1000000000); the dispatcher treats anything else as a host
// contract violation and never copies it to the guest.
struct HostStatResult {
    HostFileStatus status{};
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Nanosecond clock result. The service specifies the clock domain; all uint64
// values, including zero, are valid successful observations.
struct HostMonotonicTimeResult {
    std::uint64_t nanoseconds{};
    std::uint32_t error{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

// A wall-clock observation paired with a counter observation in the same
// monotonic epoch. A failing sample publishes neither value.
struct HostClockPairResult {
    HostWallClockResult wall;
    std::uint64_t absolute_nanoseconds{};
    [[nodiscard]] explicit operator bool() const noexcept { return static_cast<bool>(wall); }
};

enum class HostWaitStatus { reached, interrupted, unavailable, budget_exhausted };

// Blocking wait in the same nanosecond epoch as monotonic_time(). A zero
// deadline denotes an indefinite interruptible wait, never immediate success.
// A reached result must have a nonzero deadline and wakeup >= that deadline.
struct HostWaitResult {
    HostWaitStatus status{HostWaitStatus::unavailable};
    std::uint64_t wakeup_nanoseconds{};
};

// Physical backing capacity, not the host CPU architecture or a guest heap
// limit. Successful adapters report a positive, signed-64-bit representable size.
struct HostPhysicalMemoryResult {
    std::uint64_t bytes{};
    std::uint32_t error{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

// utimes/futimes supply two LP64 timevals (64-bit seconds, signed 32-bit
// microseconds and four padding bytes each). Native adapters receive normalized
// timespecs; a null guest buffer requests current time with native authorization.
struct HostFileTimeUpdate {
    DarwinTimespec access_time{};
    DarwinTimespec modification_time{};
    bool use_current_time{};
};

// Logical guest mount identity plus native backing capacity. No host mount
// structure or host pathname is copied directly into a guest record.
struct HostFilesystemStatus {
    std::uint32_t block_size{};
    std::int32_t io_size{};
    std::uint64_t blocks{}, blocks_free{}, blocks_available{}, files{}, files_free{};
    std::array<std::int32_t, 2> id{};
    std::uint32_t owner{}, type{}, flags{}, subtype{}, extended_flags{};
    std::string type_name, mount_path, source, volume_name;
};

struct HostFilesystemResult {
    HostFilesystemStatus status;
    std::uint32_t error{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

struct HostFilesystemsResult {
    std::vector<HostFilesystemStatus> filesystems;
    std::uint32_t error{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

struct HostAttributesResult {
    HostFileStatus status;
    std::optional<std::string> name;
    std::array<std::int32_t, 2> filesystem_id{};
    std::uint32_t error{};
    std::optional<std::string> full_path{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

// Complete guest-visible link contents, without a trailing or embedded NUL.
// The dispatcher truncates this bounded result to readlink's requested count.
struct HostReadlinkResult {
    std::string target;
    std::uint32_t error{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

struct HostSharedMappingResult {
    std::shared_ptr<MemoryBacking> backing;
    std::uint32_t error{};
    [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

// Guest-visible state of terminal descriptor fd for ioctl(2) TIOCGETA and
// TIOCGWINSZ. The host reports only that fd is a terminal and its window
// size; the dispatcher encodes struct winsize and a synthetic cooked-mode
// struct termios (XNU bsd/sys/ttydefaults.h) itself, so no host terminal
// settings or layouts reach the guest. An open descriptor that is not a
// terminal reports ENOTTY and an unknown descriptor EBADF. A zero dimension
// means the size is unknown, as XNU reports for a never-sized terminal.
struct HostTerminalResult {
    std::uint16_t rows{};     // ws_row
    std::uint16_t columns{};  // ws_col
    std::uint16_t x_pixels{}; // ws_xpixel
    std::uint16_t y_pixels{}; // ws_ypixel
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Guest-visible seek state of descriptor fd for lseek(2). As in XNU's
// fp_getfvp and vnode checks, a descriptor that names no guest file reports
// EBADF, and one that cannot seek (a pipe, socket, FIFO or terminal) reports
// ESPIPE. Otherwise the host reports the open file description's current
// offset and the file size. A nonzero size_error means the size is unknown;
// like a failed vnode_size, it fails only SEEK_END. The dispatcher applies
// XNU's whence arithmetic and range checks itself and commits a new offset
// through set_offset only after every check passes. On success, a negative
// size without size_error is a host contract violation, as is a negative
// offset on anything but a character device, the only kind of file whose
// offset XNU lets go negative.
struct HostSeekResult {
    std::int64_t offset{};      // fg_offset of the open file description
    std::int64_t size{};        // vnode_size, consulted only by SEEK_END
    std::uint32_t size_error{}; // nonzero: size unknown, fails SEEK_END only
    bool character_device{};    // VCHR: negative offsets are allowed
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Outcome of committing a validated lseek(2) offset to descriptor fd. On
// error the host leaves the descriptor's offset unchanged.
struct HostSetOffsetResult {
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Guest-visible state of descriptor fd for pread(2) or pwrite(2), as
// preparefileread, preparefilewrite and valid_for_random_access in
// bsd/kern/sys_generic.c see it. An unknown descriptor, or one not open for
// the requested direction, reports EBADF. A pipe, socket or FIFO reports
// ESPIPE and a terminal ENXIO. character_device marks a VCHR vnode, the
// only kind on which vn_read and vn_write accept a negative offset.
struct HostRandomAccessResult {
    bool character_device{};
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Guest-visible flags of descriptor fd for fcntl(2) F_GETFD, F_SETFD and
// F_GETFL, as sys_fcntl_nocancel sees them once fp_lookup resolves fd. An
// unknown descriptor reports EBADF. Otherwise the host reports the
// descriptor's own close-on-exec flag and the open file description's status
// flags in open(2) form, OFLAGS(f_flag): exactly one of O_RDONLY, O_WRONLY or
// O_RDWR plus any of O_NONBLOCK, O_APPEND, O_ASYNC, O_FSYNC and O_DSYNC. On
// success, an O_ACCMODE access mode or any other bit is a host contract
// violation and never reaches the guest.
struct HostDescriptorFlagsResult {
    bool close_on_exec{};         // close-on-exec flag of the descriptor itself
    std::uint32_t status_flags{}; // OFLAGS(f_flag) of the open file description
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Outcome of setting (close_on_exec true) or clearing descriptor fd's
// close-on-exec flag for fcntl(2) F_SETFD. On error the flag stays
// unchanged.
struct HostSetCloseOnExecResult {
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Outcome of committing new OFLAGS(f_flag) status flags to descriptor fd's
// open file description for fcntl(2) F_SETFL. On error the flags stay
// unchanged.
struct HostSetStatusFlagsResult {
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Outcome of handing the file behind descriptor fd its new non-blocking
// (FIONBIO) or asynchronous I/O (FIOASYNC) state, as fo_ioctl does for
// fcntl(2) F_SETFL. On error the file keeps its previous I/O state.
struct HostFileModeResult {
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Outcome of setting or clearing the FG_NOSIGPIPE flag of descriptor fd's
// open file description for fcntl(2) F_SETNOSIGPIPE. On error the flag stays
// unchanged.
struct HostSetNoSigpipeResult {
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// FG_NOSIGPIPE state of descriptor fd's open file description for fcntl(2)
// F_GETNOSIGPIPE. While it is set, a write that fails with EPIPE reports the
// error without raising SIGPIPE.
struct HostNoSigpipeResult {
    bool no_sigpipe{};
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

// Outcome of moving the file behind descriptor fd to stable storage for
// fsync(2), fsync_nocancel and fdatasync(2), as fsync_common does. EBADF
// means the guest does not have fd open and ENOTSUP that fd names no vnode;
// any other error is the file system's own and leaves fd open.
struct HostSyncResult {
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == 0;
    }
};

class SysvIpcRegistry;

class DarwinHostServices : public CpuCounterSource {
public:
    virtual ~DarwinHostServices() = default;

    [[nodiscard]] virtual HostWriteResult write(
        std::int32_t fd,
        std::span<const std::byte> bytes) = 0;

    // The dispatcher supplies a bounded, copied pathname and Darwin flag/mode
    // values. The host owns path resolution and descriptor allocation.
    [[nodiscard]] virtual HostOpenResult open_file(
        std::string_view path, std::uint32_t flags, std::uint32_t mode) {
        static_cast<void>(path);
        static_cast<void>(flags);
        static_cast<void>(mode);
        return {0, kDarwinErrnoEnosys};
    }

    // Absolute paths ignore dirfd. CWD-only adapters can inherit these
    // fallbacks; adapters with directory descriptors override the *at methods.
    [[nodiscard]] virtual HostOpenResult open_file_at(
        std::int32_t dirfd, std::string_view path, std::uint32_t flags, std::uint32_t mode) {
        if (dirfd == kDarwinAtFdcwd || path.starts_with('/')) return open_file(path, flags, mode);
        return {0, kDarwinErrnoEnosys};
    }

    // POSIX shared memory syscalls (XNU #266 shm_open, #267 shm_unlink).
    [[nodiscard]] virtual HostOpenResult shm_open_object(
        std::string_view name, std::uint32_t flags, std::uint32_t mode) {
        static_cast<void>(name);
        static_cast<void>(flags);
        static_cast<void>(mode);
        return {0, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult shm_unlink_object(std::string_view name) {
        static_cast<void>(name);
        return {kDarwinErrnoEnosys};
    }

    struct HostPosixSemOpenResult {
        std::uint64_t handle{};
        std::uint64_t sem_id{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };
    struct HostPosixSemOpResult {
        std::uint64_t sem_id{};
        bool acquired{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };
    struct HostProcFdEntry {
        std::int32_t fd{-1};
        std::uint32_t fdtype{};
    };
    struct HostProcFdVnodeInfo {
        std::uint32_t open_flags{};
        std::int64_t offset{};
        std::uint32_t guard_flags{};
        HostFileStatus status{};
        std::string path{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };

    [[nodiscard]] virtual HostPosixSemOpenResult open_posix_sem(
        std::string_view name, std::uint32_t flags, std::uint32_t mode, std::uint32_t value) {
        static_cast<void>(name);
        static_cast<void>(flags);
        static_cast<void>(mode);
        static_cast<void>(value);
        return {0U, 0U, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult close_posix_sem(std::uint64_t handle) {
        static_cast<void>(handle);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult unlink_posix_sem(std::string_view name) {
        static_cast<void>(name);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPosixSemOpResult trywait_posix_sem(std::uint64_t handle) {
        static_cast<void>(handle);
        return {0U, false, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual std::optional<std::uint64_t> resolve_posix_sem_id(std::uint64_t handle) {
        static_cast<void>(handle);
        return std::nullopt;
    }

    [[nodiscard]] virtual HostPosixSemOpResult post_posix_sem(std::uint64_t handle, bool consumed_by_waiter) {
        static_cast<void>(handle);
        static_cast<void>(consumed_by_waiter);
        return {0U, false, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual std::string current_working_directory() {
        return "/";
    }

    [[nodiscard]] virtual std::vector<HostProcFdEntry> list_open_descriptors() {
        return {};
    }

    [[nodiscard]] virtual HostProcFdVnodeInfo describe_descriptor_vnode(std::int32_t fd) {
        static_cast<void>(fd);
        return {0U, 0, 0U, {}, {}, kDarwinErrnoEbadf};
    }

    struct HostFileportExportResult {
        std::shared_ptr<void> object{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U && object != nullptr; }
    };

    [[nodiscard]] virtual HostFileportExportResult export_fileport_descriptor(std::int32_t fd) {
        static_cast<void>(fd);
        return {{}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostOpenResult adopt_fileport_descriptor(std::shared_ptr<void> object) {
        static_cast<void>(object);
        return {0, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual SysvIpcRegistry* sysv_ipc_registry() {
        return nullptr;
    }

    [[nodiscard]] virtual HostPathOperationResult check_access(
        std::string_view path, std::uint32_t mode, std::uint32_t flags) {
        static_cast<void>(path);
        static_cast<void>(mode);
        static_cast<void>(flags);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult check_access_at(
        std::int32_t dirfd, std::string_view path, std::uint32_t mode, std::uint32_t flags) {
        if (dirfd == kDarwinAtFdcwd || path.starts_with('/')) return check_access(path, mode, flags);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult set_path_times(std::string_view path, const HostFileTimeUpdate& times) {
        static_cast<void>(path);
        static_cast<void>(times);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult set_file_times(std::int32_t fd, const HostFileTimeUpdate& times) {
        static_cast<void>(fd);
        static_cast<void>(times);
        return {kDarwinErrnoEbadf};
    }

    [[nodiscard]] virtual HostFilesystemResult filesystem_status_path(std::string_view path) {
        static_cast<void>(path);
        return {{}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostFilesystemResult filesystem_status_fd(std::int32_t fd) {
        static_cast<void>(fd);
        return {{}, kDarwinErrnoEbadf};
    }

    [[nodiscard]] virtual HostFilesystemsResult filesystems(std::uint32_t flags) {
        static_cast<void>(flags);
        return {{}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostAttributesResult attributes_path(std::string_view path, bool nofollow, bool nofollow_any) {
        if (nofollow_any) return {{}, {}, {}, kDarwinErrnoEnotsup};
        const auto result = nofollow ? link_status(path) : path_status(path);
        return {result.status, {}, {result.status.device, 0}, result.error};
    }

    [[nodiscard]] virtual HostAttributesResult attributes_fd(std::int32_t fd) {
        const auto result = file_status(fd);
        return {result.status, {}, {result.status.device, 0}, result.error};
    }

    virtual void set_active_thread_id(std::uint64_t thread_id) noexcept {
        static_cast<void>(thread_id);
    }

    virtual void clear_thread_directory(std::uint64_t thread_id) noexcept {
        static_cast<void>(thread_id);
    }

    [[nodiscard]] virtual HostDirectoryChangeResult change_directory(std::string_view path) {
        static_cast<void>(path);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostDirectoryChangeResult change_directory_fd(std::int32_t fd) {
        static_cast<void>(fd);
        return {kDarwinErrnoEbadf};
    }

    [[nodiscard]] virtual HostDirectoryChangeResult change_thread_directory(std::string_view path) {
        static_cast<void>(path);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostDirectoryChangeResult change_thread_directory_fd(std::int32_t fd) {
        static_cast<void>(fd);
        return {kDarwinErrnoEbadf};
    }

    [[nodiscard]] virtual HostPathOperationResult make_directory(std::string_view path, std::uint32_t mode) {
        static_cast<void>(path);
        static_cast<void>(mode);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult make_fifo(std::string_view path, std::uint32_t mode) {
        static_cast<void>(path);
        static_cast<void>(mode);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult make_fifo_at(std::int32_t dirfd, std::string_view path, std::uint32_t mode) {
        if (dirfd == kDarwinAtFdcwd || path.starts_with('/')) return make_fifo(path, mode);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult remove_directory(std::string_view path) {
        static_cast<void>(path);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult remove_file(std::string_view path) {
        static_cast<void>(path);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult rename_path(std::string_view from, std::string_view to) {
        static_cast<void>(from);
        static_cast<void>(to);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult link_path(std::string_view from, std::string_view to, bool follow) {
        static_cast<void>(from);
        static_cast<void>(to);
        static_cast<void>(follow);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult link_path_at(
        std::int32_t fromfd, std::string_view from, std::int32_t tofd, std::string_view to, std::uint32_t flags) {
        if ((flags & ~kDarwinAtSymlinkFollow) != 0) return {kDarwinErrnoEinval};
        if ((fromfd == kDarwinAtFdcwd || from.starts_with('/')) &&
            (tofd == kDarwinAtFdcwd || to.starts_with('/'))) {
            return link_path(from, to, (flags & kDarwinAtSymlinkFollow) != 0);
        }
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult make_symlink(std::string_view target, std::string_view path) {
        static_cast<void>(target);
        static_cast<void>(path);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult make_symlink_at(
        std::string_view target, std::int32_t dirfd, std::string_view path) {
        if (dirfd == kDarwinAtFdcwd || path.starts_with('/')) return make_symlink(target, path);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult resize_path(std::string_view path, std::int64_t length) {
        static_cast<void>(path);
        static_cast<void>(length);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult resize_file(std::int32_t fd, std::int64_t length) {
        static_cast<void>(fd);
        static_cast<void>(length);
        return {kDarwinErrnoEbadf};
    }

    [[nodiscard]] virtual HostPathOperationResult make_directory_at(
        std::int32_t dirfd, std::string_view path, std::uint32_t mode) {
        if (dirfd == kDarwinAtFdcwd || path.starts_with('/')) return make_directory(path, mode);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult remove_file_at(
        std::int32_t dirfd, std::string_view path, std::uint32_t flags) {
        if ((flags & ~kDarwinAtRemovedir) != 0) return {kDarwinErrnoEinval};
        if (dirfd != kDarwinAtFdcwd && !path.starts_with('/')) return {kDarwinErrnoEnosys};
        return (flags & kDarwinAtRemovedir) != 0 ? remove_directory(path) : remove_file(path);
    }

    [[nodiscard]] virtual HostPathOperationResult rename_path_at(
        std::int32_t fromfd, std::string_view from, std::int32_t tofd, std::string_view to) {
        if ((fromfd == kDarwinAtFdcwd || from.starts_with('/')) &&
            (tofd == kDarwinAtFdcwd || to.starts_with('/'))) return rename_path(from, to);
        return {kDarwinErrnoEnosys};
    }

    // F_GETPATH returns an absolute guest path, without embedded NULs and
    // shorter than MAXPATHLEN. The dispatcher adds the terminating NUL.
    [[nodiscard]] virtual HostDescriptorPathResult descriptor_path(std::int32_t fd) {
        static_cast<void>(fd);
        return {{}, kDarwinErrnoEbadf};
    }

    // Returns whole records that fit max_bytes using darwin_dirent64_record_size,
    // advancing the shared directory cursor on success. Empty success means EOF.
    // The dispatcher validates guest outputs before this stateful operation.
    [[nodiscard]] virtual HostDirectoryReadResult directory_entries(std::int32_t fd, std::size_t max_bytes) {
        static_cast<void>(fd);
        static_cast<void>(max_bytes);
        return {{}, 0, false, kDarwinErrnoEnosys};
    }

    // Bulk attribute records vary in size. Peek at a bounded directory batch,
    // then use set_offset with the last cookie actually copied to the guest.
    [[nodiscard]] virtual HostDirectoryReadResult peek_directory_entries(std::int32_t, std::size_t) {
        return {{}, 0, false, kDarwinErrnoEnosys};
    }

    // Fill at most bytes.size() bytes from guest descriptor fd. A successful
    // zero-byte result is end-of-file. Hosts that do not override this expose
    // no readable descriptors and report EBADF, never fabricated input.
    [[nodiscard]] virtual HostReadResult read(
        std::int32_t fd,
        std::span<std::byte> bytes) {
        static_cast<void>(fd);
        static_cast<void>(bytes);
        return {0, kDarwinErrnoEbadf};
    }

    // Fill every byte of bytes from a cryptographically secure host source
    // for getentropy(2), or fail with a Darwin errno. Hosts that do not
    // override this have no entropy source and report ENOSYS, never
    // predictable or fabricated bytes.
    [[nodiscard]] virtual HostEntropyResult fill_entropy(std::span<std::byte> bytes) {
        static_cast<void>(bytes);
        return {kDarwinErrnoEnosys};
    }

    // Report the host's current wall-clock time for gettimeofday(2) as
    // seconds and microseconds since the Unix epoch. Hosts that do not
    // override this have no clock and report ENOSYS, never a fabricated time.
    [[nodiscard]] virtual HostWallClockResult wall_clock() {
        return {0, 0, kDarwinErrnoEnosys};
    }

    // Active time, sharing an epoch with the CPU counter and Mach absolute time.
    [[nodiscard]] virtual HostMonotonicTimeResult monotonic_time() {
        return {0, kDarwinErrnoEnosys};
    }

    // The matching boot-relative domain including system suspend time.
    [[nodiscard]] virtual HostMonotonicTimeResult continuous_time() {
        return {0, kDarwinErrnoEnosys};
    }

    // The default adapter brackets a continuous observation with active reads
    // and retains the greatest observed lower bound on the suspend offset.
    // Exact paired-clock adapters may override this with their native offset.
    [[nodiscard]] virtual HostMonotonicTimeResult continuous_time_base();

    [[nodiscard]] virtual HostClockPairResult wall_clock_with_absolute_time() {
        return {{0, 0, kDarwinErrnoEnosys}, 0};
    }

    [[nodiscard]] virtual HostWaitResult wait_until(std::uint64_t deadline) {
        static_cast<void>(deadline);
        return {};
    }

    [[nodiscard]] std::optional<std::uint64_t> counter_ticks() final {
        const auto time = monotonic_time();
        if (!time) return std::nullopt;
        return time.nanoseconds;
    }

    [[nodiscard]] std::optional<std::uint64_t> sleep_ticks() final {
        const auto time = continuous_time_base();
        if (!time) return std::nullopt;
        return time.nanoseconds;
    }

    [[nodiscard]] virtual HostPhysicalMemoryResult physical_memory() {
        return {0, kDarwinErrnoEnosys};
    }

    // Report the translated process's soft and hard limits for resource for
    // getrlimit(2), as proc_limitget does. The dispatcher strips
    // _RLIMIT_POSIX_FLAG and rejects resources at or above kDarwinRlimNlimits
    // before calling this, then validates the limits and encodes the LP64
    // struct rlimit itself. Hosts that do not override this have no limits
    // to report and return ENOSYS, never a fabricated limit.
    [[nodiscard]] virtual HostResourceLimitResult resource_limit(std::uint32_t resource) {
        static_cast<void>(resource);
        return {0, 0, kDarwinErrnoEnosys};
    }

    // Commit new soft and hard limits for resource for setrlimit(2), applying
    // any resource-specific effect as dosetrlimit does before
    // proc_limitupdate. The dispatcher calls this only after it has stripped
    // _RLIMIT_POSIX_FLAG, rejected resources at or above kDarwinRlimNlimits,
    // read the current limits through resource_limit and checked the request
    // against them (EPERM for raising either limit above the current hard
    // limit, then EINVAL for a soft limit above the new hard limit), so
    // soft_limit never exceeds hard_limit and hard_limit never exceeds
    // kDarwinRlimInfinity. On error the previous limits stay in effect. Hosts
    // that do not override this have no limits to change and return ENOSYS,
    // never a fabricated success.
    [[nodiscard]] virtual HostSetResourceLimitResult set_resource_limit(
        std::uint32_t resource,
        std::uint64_t soft_limit,
        std::uint64_t hard_limit) {
        static_cast<void>(resource);
        static_cast<void>(soft_limit);
        static_cast<void>(hard_limit);
        return {kDarwinErrnoEnosys};
    }

    // Describe guest descriptor fd for fstat64(2). The host reports only
    // guest-visible metadata; the dispatcher validates it and encodes the
    // arm64 struct stat64 itself. Hosts that do not override this expose no
    // descriptors to describe and report EBADF, never fabricated metadata.
    // (Not named fstat, which some host C runtimes define as a macro.)
    [[nodiscard]] virtual HostStatResult file_status(std::int32_t fd) {
        static_cast<void>(fd);
        return {{}, kDarwinErrnoEbadf};
    }

    // mmap needs an accurate backing length. Hosts whose ordinary fstat view
    // is synthetic can restrict eligible descriptors through this hook.
    [[nodiscard]] virtual HostStatResult file_mapping_status(std::int32_t fd) {
        return file_status(fd);
    }

    // Optional state on a read-only sysroot open file description, shared by
    // duplicates. Reusing the descriptor number must not inherit the snapshot.
    [[nodiscard]] virtual std::optional<macho::VerifiedDylib>* dylib_snapshot(std::int32_t) {
        return nullptr;
    }

    // The returned backing owns its file lifetime after the guest closes fd.
    [[nodiscard]] virtual HostSharedMappingResult shared_file_mapping(std::int32_t fd) {
        static_cast<void>(fd);
        return {{}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostStatResult path_status(std::string_view path) {
        static_cast<void>(path);
        return {{}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostStatResult link_status(std::string_view path) {
        static_cast<void>(path);
        return {{}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostReadlinkResult read_link(std::string_view path) {
        static_cast<void>(path);
        return {{}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostStatResult path_status_at(
        std::int32_t dirfd, std::string_view path, std::uint32_t flags) {
        if ((flags & ~(kDarwinAtSymlinkNofollow | kDarwinAtFdonly)) != 0) return {{}, kDarwinErrnoEinval};
        if ((flags & kDarwinAtFdonly) != 0) return file_status(dirfd);
        if (dirfd != kDarwinAtFdcwd && !path.starts_with('/')) return {{}, kDarwinErrnoEnosys};
        return (flags & kDarwinAtSymlinkNofollow) != 0 ? link_status(path) : path_status(path);
    }

    [[nodiscard]] virtual HostReadlinkResult read_link_at(std::int32_t dirfd, std::string_view path) {
        if (dirfd == kDarwinAtFdcwd || path.starts_with('/')) return read_link(path);
        return {{}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostReadlinkResult read_link_fd(std::int32_t fd) {
        static_cast<void>(fd);
        return {{}, kDarwinErrnoEnosys};
    }

    // Release guest descriptor fd for close(2). As in XNU, any result other
    // than EBADF means fd was released and must not be closed again. Hosts
    // that do not override this expose no closable descriptors and report
    // EBADF, never a fabricated success.
    [[nodiscard]] virtual HostCloseResult close(std::int32_t fd) {
        static_cast<void>(fd);
        return {kDarwinErrnoEbadf};
    }

    // Duplicate guest descriptor fd for dup(2), as fdalloc and finishdup do
    // together: allocate the lowest free descriptor at or above 0 and below
    // the soft RLIMIT_NOFILE limit, point it at fd's open file description
    // and leave its own close-on-exec flag clear. The dispatcher calls this
    // only for an fd that is not negative. Report EBADF for an fd the guest
    // does not have open and EMFILE for a full descriptor table; on error no
    // descriptor is allocated. Hosts that do not override this expose no
    // descriptors and report EBADF, never a fabricated descriptor.
    [[nodiscard]] virtual HostDuplicateResult duplicate(std::int32_t fd) {
        static_cast<void>(fd);
        return {0, kDarwinErrnoEbadf};
    }

    // Duplicate guest descriptor from onto descriptor to for dup2(2), as dup2
    // in bsd/kern/kern_descrip.c does. The dispatcher calls this only when
    // neither from nor to is negative. Report EBADF for a from the guest
    // does not have open and for a to at or above the soft RLIMIT_NOFILE
    // limit. A to equal to from changes nothing, not even its close-on-exec
    // flag. Otherwise close any descriptor open at to, discarding its close
    // error as fp_close_and_unlock's is, then point to at from's open file
    // description with to's own close-on-exec flag clear. On error no
    // descriptor changes. A successful result names to. Hosts that do not
    // override this expose no descriptors and report EBADF, never a
    // fabricated descriptor.
    [[nodiscard]] virtual HostDuplicateResult duplicate_to(
        std::int32_t from,
        std::int32_t to) {
        static_cast<void>(from);
        static_cast<void>(to);
        return {0, kDarwinErrnoEbadf};
    }

    // Duplicate guest descriptor fd for fcntl(2) F_DUPFD and F_DUPFD_CLOEXEC,
    // as fdalloc and finishdup do together: allocate the lowest free
    // descriptor at or above minimum and below the soft RLIMIT_NOFILE limit,
    // point it at fd's open file description and set the new descriptor's
    // own close-on-exec flag exactly when close_on_exec is true. The
    // dispatcher calls this only after descriptor_flags resolves fd, and only
    // for a minimum that is not negative and lies below the soft
    // RLIMIT_NOFILE limit resource_limit reports. Report EMFILE when no
    // descriptor at or above minimum is free below that limit; on error no
    // descriptor is allocated. A successful result names a descriptor at or
    // above minimum other than fd. Hosts that do not override this expose no
    // descriptors and report EBADF, never a fabricated descriptor.
    [[nodiscard]] virtual HostDuplicateResult duplicate_at_least(
        std::int32_t fd,
        std::int32_t minimum,
        bool close_on_exec) {
        static_cast<void>(fd);
        static_cast<void>(minimum);
        static_cast<void>(close_on_exec);
        return {0, kDarwinErrnoEbadf};
    }

    // Describe terminal descriptor fd for ioctl(2) TIOCGETA and TIOCGWINSZ.
    // An open descriptor that is not a terminal reports ENOTTY. Hosts that
    // do not override this expose no descriptors and report EBADF, never a
    // fabricated terminal.
    struct HostNecpActionResult {
        std::int64_t retval{0};
        std::vector<std::byte> out_client_id;
        std::vector<std::byte> out_buffer;
        std::uint32_t error{0};
    };

    [[nodiscard]] virtual HostOpenResult open_necp(std::uint32_t flags) {
        static_cast<void>(flags);
        return {0, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostNecpActionResult necp_client_action(
        std::int32_t fd,
        std::uint32_t action,
        std::span<const std::byte> client_id,
        std::span<const std::byte> in_buffer,
        std::size_t out_buffer_cap) {
        static_cast<void>(fd);
        static_cast<void>(action);
        static_cast<void>(client_id);
        static_cast<void>(in_buffer);
        static_cast<void>(out_buffer_cap);
        return {0, {}, {}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostTerminalResult terminal_status(std::int32_t fd) {
        static_cast<void>(fd);
        return {0, 0, 0, 0, kDarwinErrnoEbadf};
    }

    // Handle PTY / termios / winsize / pgrp ioctls on a pseudo-terminal descriptor.
    // Non-PTY descriptors return ENOTTY so callers fall back to terminal_status().
    [[nodiscard]] virtual std::uint32_t descriptor_pty_ioctl(
        std::int32_t fd,
        std::uint32_t command,
        std::span<std::byte> arg_bytes,
        std::uint32_t caller_pid) {
        static_cast<void>(fd);
        static_cast<void>(command);
        static_cast<void>(arg_bytes);
        static_cast<void>(caller_pid);
        return kDarwinErrnoEnotty;
    }

    // Describe the seek state of guest descriptor fd for lseek(2): the open
    // file description's current offset and the file size, or EBADF for an
    // unknown descriptor and ESPIPE for one that cannot seek. Hosts that do
    // not override this expose no seekable descriptors and report EBADF,
    // never a fabricated offset.
    [[nodiscard]] virtual HostSeekResult seek_status(std::int32_t fd) {
        static_cast<void>(fd);
        return {0, 0, 0, false, kDarwinErrnoEbadf};
    }

    // Commit offset as descriptor fd's new file offset for lseek(2). The
    // dispatcher calls this only after XNU's whence arithmetic and range
    // checks pass. On error the offset stays unchanged. Hosts that do not
    // override this report EBADF, never a fabricated success.
    [[nodiscard]] virtual HostSetOffsetResult set_offset(std::int32_t fd, std::int64_t offset) {
        static_cast<void>(fd);
        static_cast<void>(offset);
        return {kDarwinErrnoEbadf};
    }

    // Describe descriptor fd for pread(2) (for_write false) or pwrite(2)
    // (for_write true), as preparefileread or preparefilewrite and then
    // valid_for_random_access see it. The dispatcher applies XNU's offset
    // and size checks itself. Hosts that do not override this expose no
    // descriptors and report EBADF, never a fabricated file.
    [[nodiscard]] virtual HostRandomAccessResult random_access_status(
        std::int32_t fd,
        bool for_write) {
        static_cast<void>(fd);
        static_cast<void>(for_write);
        return {false, kDarwinErrnoEbadf};
    }

    // Fill at most bytes.size() bytes of descriptor fd starting at offset
    // for pread(2), leaving its file offset unchanged. A successful
    // zero-byte result is end-of-file. The dispatcher calls this only after
    // random_access_status and the offset checks pass, with a nonempty span
    // whose range ends at or below INT64_MAX. Hosts that do not override
    // this report EBADF, never fabricated input.
    [[nodiscard]] virtual HostReadResult read_at(
        std::int32_t fd,
        std::span<std::byte> bytes,
        std::int64_t offset) {
        static_cast<void>(fd);
        static_cast<void>(bytes);
        static_cast<void>(offset);
        return {0, kDarwinErrnoEbadf};
    }

    // Store at most bytes.size() bytes to descriptor fd starting at offset
    // for pwrite(2), ignoring O_APPEND and leaving its file offset
    // unchanged. The dispatcher calls this under the same contract as
    // read_at. Hosts that do not override this report EBADF, never a
    // fabricated success.
    [[nodiscard]] virtual HostWriteResult write_at(
        std::int32_t fd,
        std::span<const std::byte> bytes,
        std::int64_t offset) {
        static_cast<void>(fd);
        static_cast<void>(bytes);
        static_cast<void>(offset);
        return {0, kDarwinErrnoEbadf};
    }

    // Describe descriptor fd for fcntl(2) F_GETFD and F_GETFL, and resolve
    // it before F_SETFD, as fp_lookup does in sys_fcntl_nocancel: the
    // descriptor's own close-on-exec flag and the open file description's
    // OFLAGS(f_flag) status flags. The dispatcher validates the flags itself.
    // Hosts that do not override this expose no descriptors and report
    // EBADF, never fabricated flags.
    [[nodiscard]] virtual HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) {
        static_cast<void>(fd);
        return {false, 0, kDarwinErrnoEbadf};
    }

    // Set (close_on_exec true) or clear descriptor fd's close-on-exec flag
    // for fcntl(2) F_SETFD. The dispatcher calls this only after
    // descriptor_flags resolves fd. On error the flag stays unchanged. Hosts
    // that do not override this report EBADF, never a fabricated success.
    [[nodiscard]] virtual HostSetCloseOnExecResult set_close_on_exec(
        std::int32_t fd,
        bool close_on_exec) {
        static_cast<void>(fd);
        static_cast<void>(close_on_exec);
        return {kDarwinErrnoEbadf};
    }

    // Commit status_flags as the OFLAGS(f_flag) status flags of descriptor
    // fd's open file description for fcntl(2) F_SETFL and ioctl(2) FIONBIO
    // and FIOASYNC. The dispatcher calls this only after descriptor_flags
    // resolves fd, keeping the access mode it reported and changing only
    // FCNTLFLAGS bits. On error the flags stay unchanged. Hosts that do not
    // override this report EBADF, never a fabricated success.
    [[nodiscard]] virtual HostSetStatusFlagsResult set_status_flags(
        std::int32_t fd,
        std::uint32_t status_flags) {
        static_cast<void>(fd);
        static_cast<void>(status_flags);
        return {kDarwinErrnoEbadf};
    }

    // Switch the file behind descriptor fd to non-blocking (nonblocking
    // true) or blocking I/O, as fo_ioctl(FIONBIO) does for fcntl(2) F_SETFL
    // and ioctl(2) FIONBIO. The dispatcher calls this only after
    // set_status_flags succeeds, and for F_SETFL again with nonblocking
    // false to undo O_NONBLOCK when set_async_io fails. Hosts that do not
    // override this report EBADF, never a fabricated success.
    [[nodiscard]] virtual HostFileModeResult set_nonblocking_io(
        std::int32_t fd,
        bool nonblocking) {
        static_cast<void>(fd);
        static_cast<void>(nonblocking);
        return {kDarwinErrnoEbadf};
    }

    // Switch the file behind descriptor fd to asynchronous (SIGIO-driven,
    // asynchronous true) or ordinary I/O, as fo_ioctl(FIOASYNC) does for
    // fcntl(2) F_SETFL and ioctl(2) FIOASYNC. The dispatcher calls this only
    // after set_status_flags succeeds, and for F_SETFL only once
    // set_nonblocking_io has succeeded too. Hosts that do not override this
    // report EBADF, never a fabricated success.
    [[nodiscard]] virtual HostFileModeResult set_async_io(
        std::int32_t fd,
        bool asynchronous) {
        static_cast<void>(fd);
        static_cast<void>(asynchronous);
        return {kDarwinErrnoEbadf};
    }

    // Set (enabled true) or clear the FG_NOSIGPIPE flag of the open file
    // description behind descriptor fd, as fcntl(2) F_SETNOSIGPIPE does. The
    // flag belongs to the description, so every descriptor naming it sees the
    // change, and on error it stays unchanged. Hosts that do not override
    // this report EBADF, never a fabricated success.
    [[nodiscard]] virtual HostSetNoSigpipeResult set_no_sigpipe(
        std::int32_t fd,
        bool enabled) {
        static_cast<void>(fd);
        static_cast<void>(enabled);
        return {kDarwinErrnoEbadf};
    }

    // Report the FG_NOSIGPIPE flag of the open file description behind
    // descriptor fd for fcntl(2) F_GETNOSIGPIPE. Hosts that do not override
    // this report EBADF, never a fabricated success.
    [[nodiscard]] virtual HostNoSigpipeResult no_sigpipe(std::int32_t fd) {
        static_cast<void>(fd);
        return {false, kDarwinErrnoEbadf};
    }

    // Move the file behind descriptor fd to stable storage for fsync(2),
    // fsync_nocancel and fdatasync(2). data_only asks for the MNT_DWAIT
    // flush fdatasync makes instead of the full MNT_WAIT one. The host
    // reports EBADF for a descriptor the guest does not have open, ENOTSUP
    // for one that names no vnode, or the file system's own error, which
    // leaves fd open. Hosts that do not override this report EBADF, never a
    // fabricated success.
    [[nodiscard]] virtual HostSyncResult synchronize_file(
        std::int32_t fd,
        bool data_only) {
        static_cast<void>(fd);
        static_cast<void>(data_only);
        return {kDarwinErrnoEbadf};
    }

    struct HostPipeResult {
        std::int32_t read_fd{-1};
        std::int32_t write_fd{-1};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
    };

    struct HostPollQuery {
        std::int32_t fd{-1};
        std::int16_t events{};
        std::int16_t revents{};
        std::int64_t read_bytes{};
        std::int64_t write_bytes{};
        std::uint32_t sock_notes{};
        std::uint32_t sock_error{};
        bool eof{};
        bool is_host_socket{};
    };

    struct HostKqueueResult {
        std::int32_t fd{-1};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
    };

    struct DarwinKevent {
        std::uint64_t ident{};
        std::int16_t filter{};
        std::uint16_t flags{};
        std::uint32_t fflags{};
        std::int64_t data{};
        std::uint64_t udata{};
        std::array<std::uint64_t, 2> ext{};
    };

    struct HostKeventResult {
        std::size_t event_count{};
        std::uint32_t error{};
        std::optional<std::uint64_t> next_timer_deadline{};
        bool has_host_socket_filters{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
    };

    struct HostSocketResult {
        std::int32_t fd{-1};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
    };

    struct HostSocketPairResult {
        std::int32_t fd0{-1};
        std::int32_t fd1{-1};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
    };

    struct HostSocketTransferResult {
        std::uint64_t bytes{};
        std::int32_t accepted_fd{-1};
        std::uint32_t msg_flags{};
        std::vector<std::byte> address{};
        std::vector<std::int32_t> received_fds{};
        std::vector<std::byte> option_value{};
        std::uint32_t error{};
        // Separates end-of-file from a zero-length datagram.
        bool end_of_stream{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
    };

    [[nodiscard]] virtual HostPipeResult create_pipe() {
        return {-1, -1, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual std::uint32_t query_descriptor_readiness(std::span<HostPollQuery> queries) {
        static_cast<void>(queries);
        return kDarwinErrnoEnosys;
    }

    [[nodiscard]] virtual std::uint32_t descriptor_bytes_available(std::int32_t fd, std::uint32_t& bytes) {
        static_cast<void>(fd);
        bytes = 0;
        return kDarwinErrnoEnotty;
    }

    [[nodiscard]] virtual HostKqueueResult create_kqueue(
        bool guarded, std::uint64_t guard, std::uint32_t guard_flags) {
        static_cast<void>(guarded);
        static_cast<void>(guard);
        static_cast<void>(guard_flags);
        return {-1, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostKeventResult poll_kqueue(
        std::int32_t kq_fd,
        std::span<const DarwinKevent> changes,
        std::span<DarwinKevent> events,
        std::uint64_t now_nanoseconds,
        std::uint32_t pending_signals) {
        static_cast<void>(kq_fd);
        static_cast<void>(changes);
        static_cast<void>(events);
        static_cast<void>(now_nanoseconds);
        static_cast<void>(pending_signals);
        return {0, kDarwinErrnoEnosys, std::nullopt, false};
    }

    [[nodiscard]] virtual HostSocketResult create_socket(
        std::int32_t domain, std::int32_t type, std::int32_t protocol) {
        static_cast<void>(domain);
        static_cast<void>(type);
        static_cast<void>(protocol);
        return {-1, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostSocketPairResult create_socketpair(
        std::int32_t domain, std::int32_t type, std::int32_t protocol) {
        static_cast<void>(domain);
        static_cast<void>(type);
        static_cast<void>(protocol);
        return {-1, -1, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostCloseResult bind_socket(
        std::int32_t fd, std::span<const std::byte> darwin_addr) {
        static_cast<void>(fd);
        static_cast<void>(darwin_addr);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostCloseResult listen_socket(std::int32_t fd, std::int32_t backlog) {
        static_cast<void>(fd);
        static_cast<void>(backlog);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostSocketTransferResult accept_socket(std::int32_t fd, bool nonblocking) {
        static_cast<void>(fd);
        static_cast<void>(nonblocking);
        return {0, -1, 0, {}, {}, {}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostCloseResult connect_socket(
        std::int32_t fd, std::span<const std::byte> darwin_addr, bool nonblocking) {
        static_cast<void>(fd);
        static_cast<void>(darwin_addr);
        static_cast<void>(nonblocking);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostSocketTransferResult send_socket(
        std::int32_t fd, std::span<const std::byte> data, std::uint32_t flags,
        std::span<const std::byte> dest_addr, std::span<const std::int32_t> pass_fds) {
        static_cast<void>(fd);
        static_cast<void>(data);
        static_cast<void>(flags);
        static_cast<void>(dest_addr);
        static_cast<void>(pass_fds);
        return {0, -1, 0, {}, {}, {}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostSocketTransferResult recv_socket(
        std::int32_t fd, std::span<std::byte> buffer, std::uint32_t flags,
        bool want_addr, bool want_fds) {
        static_cast<void>(fd);
        static_cast<void>(buffer);
        static_cast<void>(flags);
        static_cast<void>(want_addr);
        static_cast<void>(want_fds);
        return {0, -1, 0, {}, {}, {}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostCloseResult shutdown_socket(std::int32_t fd, std::int32_t how) {
        static_cast<void>(fd);
        static_cast<void>(how);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostSocketTransferResult socket_address(std::int32_t fd, bool peer) {
        static_cast<void>(fd);
        static_cast<void>(peer);
        return {0, -1, 0, {}, {}, {}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostCloseResult set_socket_option(
        std::int32_t fd, std::int32_t level, std::int32_t option,
        std::span<const std::byte> value) {
        static_cast<void>(fd);
        static_cast<void>(level);
        static_cast<void>(option);
        static_cast<void>(value);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostSocketTransferResult get_socket_option(
        std::int32_t fd, std::int32_t level, std::int32_t option, std::size_t max_len) {
        static_cast<void>(fd);
        static_cast<void>(level);
        static_cast<void>(option);
        static_cast<void>(max_len);
        return {0, -1, 0, {}, {}, {}, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual std::uint64_t socket_timeout_ns(std::int32_t fd, bool is_send) {
        static_cast<void>(fd);
        static_cast<void>(is_send);
        return 0ULL;
    }

    [[nodiscard]] virtual HostCloseResult set_descriptor_guard(
        std::int32_t fd, std::uint64_t guard, std::uint32_t guard_flags) {
        static_cast<void>(fd);
        static_cast<void>(guard);
        static_cast<void>(guard_flags);
        return {0};
    }

    [[nodiscard]] virtual HostCloseResult check_descriptor_guard(
        std::int32_t fd, std::uint64_t guard, std::uint32_t required_flag) {
        static_cast<void>(fd);
        static_cast<void>(guard);
        static_cast<void>(required_flag);
        return {0};
    }

    [[nodiscard]] virtual HostCloseResult guarded_close(std::int32_t fd, std::uint64_t guard) {
        static_cast<void>(guard);
        return close(fd);
    }

    [[nodiscard]] virtual HostCloseResult change_path_mode(
        std::int32_t dirfd, std::string_view path, std::uint32_t mode, std::uint32_t flags) {
        static_cast<void>(dirfd);
        static_cast<void>(path);
        static_cast<void>(mode);
        static_cast<void>(flags);
        return {kDarwinErrnoEnosys};
    }

    struct HostSpawnFileAction {
        std::uint32_t type{}; // 0=OPEN, 1=CLOSE, 2=DUP2, 3=INHERIT, 4=FILEPORT_DUP2, 5=CHDIR, 6=FCHDIR
        std::int32_t fd{-1};
        std::int32_t new_fd{-1};
        std::uint32_t open_flags{};
        std::uint32_t open_mode{};
        std::string path{};
        std::shared_ptr<void> fileport_object{};
    };

    struct HostSpawnRequest {
        std::string path;
        std::vector<std::string> arguments;
        std::vector<std::string> environment;
        std::vector<HostSpawnFileAction> file_actions;
        std::uint16_t flags{};
        std::uint32_t sigdefault{};
        std::uint32_t sigmask{};
        std::uint32_t pgroup{};
        std::uint32_t parent_pgroup{};
        std::uint32_t parent_sid{};
        std::uint32_t parent_sigmask{};
        std::uint32_t parent_ignored_signals{};
    };

    struct HostSpawnResult {
        std::uint32_t child_pid{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
    };

    struct HostChildWaitResult {
        std::uint32_t child_pid{};
        std::int32_t wait_status{};
        std::uint32_t error{};
        // wait4 exposes the legacy packed status. waitid can also return
        // all 32 bits of the argument to exit(2) for a normally exited child.
        std::optional<std::uint32_t> exit_code{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
    };

    struct HostForkResult {
        std::uint32_t child_pid{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
    };

    struct HostExecResult {
        std::uint32_t error{};
        bool executed{};
        std::int32_t exit_status{};
        std::uint32_t terminating_signal{};
    };

    [[nodiscard]] virtual HostSpawnResult spawn_process(const HostSpawnRequest& request) {
        static_cast<void>(request);
        return {0, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostForkResult fork_process(
        const CpuState& parent_state,
        const GuestAddressSpace& parent_address_space,
        const MachContext& parent_mach) {
        static_cast<void>(parent_state);
        static_cast<void>(parent_address_space);
        static_cast<void>(parent_mach);
        return {0, kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostExecResult exec_image(const HostSpawnRequest& request) {
        static_cast<void>(request);
        return {kDarwinErrnoEnosys, false, 0, 0};
    }

    struct HostChildJobInfo {
        std::uint32_t pgid{};
        std::uint32_t sid{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
    };

    // Borrowed during one synchronous dispatch. Enumeration and libproc
    // lookups must leave the child's exit available to wait4 and waitid.
    struct HostChildExit {
        std::uint32_t pid{}, pgid{}, sid{};
        std::int32_t wait_status{};
        std::optional<std::uint32_t> exit_code{};
        std::int32_t nice{};
        std::array<std::uint8_t, 16> uuid{};
        std::array<char, 32> name{};
    };
    [[nodiscard]] virtual std::span<const HostChildExit> unreaped_children() const noexcept { return {}; }

    [[nodiscard]] virtual HostChildWaitResult wait_child(std::int32_t pid, std::uint32_t options) {
        static_cast<void>(pid);
        static_cast<void>(options);
        return {0, 0, kDarwinErrnoEchild};
    }

    [[nodiscard]] virtual HostChildWaitResult wait_child_pgid(std::uint32_t pgid, std::uint32_t options) {
        return wait_child(pgid > 1U ? -static_cast<std::int32_t>(pgid) : 0, options);
    }

    [[nodiscard]] virtual HostChildJobInfo query_child_job_info(std::uint32_t pid) {
        static_cast<void>(pid);
        return {0, 0, kDarwinErrnoEsrch};
    }

    [[nodiscard]] virtual std::uint32_t set_child_process_group(std::uint32_t pid, std::uint32_t pgid) {
        static_cast<void>(pid);
        static_cast<void>(pgid);
        return kDarwinErrnoEsrch;
    }

    [[nodiscard]] virtual bool has_child_in_pgid(std::uint32_t pgid) {
        static_cast<void>(pgid);
        return false;
    }

    // Non-consuming query for EVFILT_PROC NOTE_EXIT on an already-exited child.
    [[nodiscard]] virtual HostChildWaitResult peek_child_exit(std::uint32_t pid) {
        static_cast<void>(pid);
        return {0, 0, kDarwinErrnoEsrch};
    }

    [[nodiscard]] virtual HostCloseResult change_fd_mode(std::int32_t fd, std::uint32_t mode) {
        static_cast<void>(fd);
        static_cast<void>(mode);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostCloseResult change_path_owner(
        std::int32_t dirfd, std::string_view path, std::uint32_t uid, std::uint32_t gid, std::uint32_t flags) {
        static_cast<void>(dirfd);
        static_cast<void>(path);
        static_cast<void>(uid);
        static_cast<void>(gid);
        static_cast<void>(flags);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostCloseResult change_fd_owner(
        std::int32_t fd, std::uint32_t uid, std::uint32_t gid) {
        static_cast<void>(fd);
        static_cast<void>(uid);
        static_cast<void>(gid);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostCloseResult change_path_flags(
        std::string_view path, std::uint32_t flags, bool follow) {
        static_cast<void>(path);
        static_cast<void>(flags);
        static_cast<void>(follow);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostCloseResult change_fd_flags(std::int32_t fd, std::uint32_t flags) {
        static_cast<void>(fd);
        static_cast<void>(flags);
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostPathOperationResult rename_path_at_ex(
        std::int32_t fromfd, std::string_view from, std::int32_t tofd, std::string_view to, std::uint32_t flags) {
        constexpr std::uint32_t kAllowed =
            kDarwinRenameSeclude | kDarwinRenameSwap | kDarwinRenameExcl | kDarwinRenameNofollowAny;
        if ((flags & ~kAllowed) != 0U ||
            ((flags & kDarwinRenameSwap) != 0U && (flags & kDarwinRenameExcl) != 0U)) {
            return {kDarwinErrnoEinval};
        }
        if ((flags & (kDarwinRenameSwap | kDarwinRenameExcl)) == 0U) {
            return rename_path_at(fromfd, from, tofd, to);
        }
        return {kDarwinErrnoEnosys};
    }

    [[nodiscard]] virtual HostDescriptorPathResult path_by_object_id(
        std::int32_t fsid0, std::int32_t fsid1, std::uint64_t object_id) {
        static_cast<void>(fsid0);
        static_cast<void>(fsid1);
        static_cast<void>(object_id);
        return {{}, kDarwinErrnoEnosys};
    }

    struct HostXattrDataResult {
        std::vector<std::byte> bytes;
        std::size_t total_size{};
        std::uint32_t error{};

        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };

    struct HostAdvisoryLockResult {
        bool conflict{};
        std::int16_t type{2}; // F_UNLCK
        std::int32_t pid{};
        std::int64_t start{};
        std::int64_t len{};
        std::uint32_t error{};

        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };

    [[nodiscard]] virtual HostXattrDataResult get_xattr_path(
        std::string_view path, std::string_view name, std::uint32_t position,
        std::uint32_t options, bool size_only, std::size_t max_size) {
        static_cast<void>(name);
        static_cast<void>(position);
        static_cast<void>(size_only);
        static_cast<void>(max_size);
        const auto st = (options & kDarwinXattrNofollow) != 0U ? link_status(path) : path_status(path);
        if (!st) return {{}, 0U, st.error};
        return {{}, 0U, kDarwinErrnoEnoattr};
    }

    [[nodiscard]] virtual HostXattrDataResult get_xattr_fd(
        std::int32_t fd, std::string_view name, std::uint32_t position,
        std::uint32_t options, bool size_only, std::size_t max_size) {
        static_cast<void>(name);
        static_cast<void>(position);
        static_cast<void>(options);
        static_cast<void>(size_only);
        static_cast<void>(max_size);
        const auto desc = descriptor_flags(fd);
        if (!desc) return {{}, 0U, desc.error};
        return {{}, 0U, kDarwinErrnoEnoattr};
    }

    [[nodiscard]] virtual HostPathOperationResult set_xattr_path(
        std::string_view path, std::string_view name, std::span<const std::byte> value,
        std::uint32_t position, std::uint32_t options) {
        static_cast<void>(name);
        static_cast<void>(value);
        static_cast<void>(position);
        const auto st = (options & kDarwinXattrNofollow) != 0U ? link_status(path) : path_status(path);
        if (!st) return {st.error};
        return {kDarwinErrnoEnotsup};
    }

    [[nodiscard]] virtual HostPathOperationResult set_xattr_fd(
        std::int32_t fd, std::string_view name, std::span<const std::byte> value,
        std::uint32_t position, std::uint32_t options) {
        static_cast<void>(name);
        static_cast<void>(value);
        static_cast<void>(position);
        static_cast<void>(options);
        const auto desc = descriptor_flags(fd);
        if (!desc) return {desc.error};
        return {kDarwinErrnoEnotsup};
    }

    [[nodiscard]] virtual HostPathOperationResult remove_xattr_path(
        std::string_view path, std::string_view name, std::uint32_t options) {
        static_cast<void>(name);
        const auto st = (options & kDarwinXattrNofollow) != 0U ? link_status(path) : path_status(path);
        if (!st) return {st.error};
        return {kDarwinErrnoEnoattr};
    }

    [[nodiscard]] virtual HostPathOperationResult remove_xattr_fd(
        std::int32_t fd, std::string_view name, std::uint32_t options) {
        static_cast<void>(name);
        static_cast<void>(options);
        const auto desc = descriptor_flags(fd);
        if (!desc) return {desc.error};
        return {kDarwinErrnoEnoattr};
    }

    [[nodiscard]] virtual HostXattrDataResult list_xattr_path(
        std::string_view path, std::uint32_t options, bool size_only, std::size_t max_size) {
        static_cast<void>(size_only);
        static_cast<void>(max_size);
        const auto st = (options & kDarwinXattrNofollow) != 0U ? link_status(path) : path_status(path);
        if (!st) return {{}, 0U, st.error};
        return {{}, 0U, 0U};
    }

    [[nodiscard]] virtual HostXattrDataResult list_xattr_fd(
        std::int32_t fd, std::uint32_t options, bool size_only, std::size_t max_size) {
        static_cast<void>(options);
        static_cast<void>(size_only);
        static_cast<void>(max_size);
        const auto desc = descriptor_flags(fd);
        if (!desc) return {{}, 0U, desc.error};
        return {{}, 0U, 0U};
    }

    [[nodiscard]] virtual HostPathOperationResult clone_file_at(
        std::int32_t src_dirfd, std::string_view src_path,
        std::int32_t dst_dirfd, std::string_view dst_path, std::uint32_t flags) {
        static_cast<void>(src_dirfd);
        static_cast<void>(src_path);
        static_cast<void>(dst_dirfd);
        static_cast<void>(dst_path);
        if ((flags & ~(kDarwinCloneNofollow | kDarwinCloneNoownercopy | kDarwinCloneAcl | kDarwinCloneNofollowAny)) != 0U) {
            return {kDarwinErrnoEinval};
        }
        return {kDarwinErrnoEnotsup};
    }

    [[nodiscard]] virtual HostPathOperationResult clone_file_fd(
        std::int32_t src_fd, std::int32_t dst_dirfd, std::string_view dst_path, std::uint32_t flags) {
        static_cast<void>(src_fd);
        static_cast<void>(dst_dirfd);
        static_cast<void>(dst_path);
        if ((flags & ~(kDarwinCloneNofollow | kDarwinCloneNoownercopy | kDarwinCloneAcl | kDarwinCloneNofollowAny)) != 0U) {
            return {kDarwinErrnoEinval};
        }
        return {kDarwinErrnoEnotsup};
    }

    [[nodiscard]] virtual HostAdvisoryLockResult advisory_lock_fcntl(
        std::int32_t fd, std::uint32_t caller_pid, bool ofd, bool query_only,
        std::int16_t type, std::int16_t whence, std::int64_t start, std::int64_t len) {
        static_cast<void>(caller_pid);
        static_cast<void>(ofd);
        static_cast<void>(query_only);
        static_cast<void>(type);
        static_cast<void>(whence);
        static_cast<void>(start);
        static_cast<void>(len);
        const auto desc = descriptor_flags(fd);
        if (!desc) return {false, 2, 0, 0, 0, desc.error};
        return {false, 2, 0, 0, 0, 0U};
    }

    [[nodiscard]] virtual HostPathOperationResult advisory_lock_flock(
        std::int32_t fd, std::uint32_t operation) {
        static_cast<void>(operation);
        const auto desc = descriptor_flags(fd);
        if (!desc) return {desc.error};
        return {0U};
    }

    struct HostVnodeEventResult {
        std::uint32_t notes{};
        std::uint64_t latest_seq{};
        bool closed{};
        std::uint32_t error{};

        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };

    [[nodiscard]] virtual HostVnodeEventResult query_vnode_events(
        std::int32_t fd, std::uint64_t since_seq) {
        static_cast<void>(since_seq);
        const auto desc = descriptor_flags(fd);
        if (!desc) return {0U, 0ULL, true, desc.error};
        return {0U, 0ULL, false, 0U};
    }

private:
    std::optional<std::uint64_t> continuous_offset_floor_{};
};

enum class SyscallAction {
    resume,
    exit_process,
    exit_thread,
    block_thread,
};

enum class SyscallDispatchError {
    none,
    not_supervisor_call,
    unsupported_svc,
    host_contract_violation,
    host_clock_failure,
    host_wait_failure,
    wait_budget_exhausted,
};

struct SyscallDispatchResult {
    SyscallDispatchError error{SyscallDispatchError::none};
    SyscallAction action{SyscallAction::resume};
    std::uint64_t syscall_number{};
    std::int32_t exit_status{};
    // A replacement image may have died by signal. Retain this separately
    // from the shell status so wait4 and waitid can represent its cause.
    std::uint32_t terminating_signal{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == SyscallDispatchError::none;
    }
};

[[nodiscard]] SyscallDispatchResult dispatch_darwin_syscall(
    CpuState& state,
    GuestAddressSpace& address_space,
    const ExecutionResult& execution,
    DarwinHostServices& host);

// Process execution passes its shared Mach context, keeping BSD thread IDs
// and semaphore state consistent across translated initializers and Mach traps.
[[nodiscard]] SyscallDispatchResult dispatch_darwin_syscall(
    CpuState& state,
    GuestAddressSpace& address_space,
    const ExecutionResult& execution,
    DarwinHostServices& host,
    MachContext& context);

[[nodiscard]] SyscallDispatchResult dispatch_darwin_syscall(
    CpuState& state,
    GuestAddressSpace& address_space,
    const ExecutionResult& execution,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    bool cooperative = false,
    GuestPthreadServices* pthreads = nullptr);

[[nodiscard]] std::string_view syscall_dispatch_error_name(SyscallDispatchError error) noexcept;

} // namespace macosarm
