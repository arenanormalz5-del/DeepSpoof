#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <AdSupport/AdSupport.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <sys/param.h>
#import <sys/mount.h>
#import <mach-o/dyld.h>
#import <string.h>
#import <stdlib.h>
#import <errno.h>
#import <time.h>
#import "fishhook.h"

#ifndef P_TRACED
#define P_TRACED 0x00000800
#endif

typedef struct {
    char hwMachine[32];
    char osBuild[16];
    char darwin[16];
    long bootTimeSec;
    uint64_t totalDisk;
    uint64_t freeDisk;
    NSInteger osMajor;
    NSInteger osMinor;
    NSInteger osPatch;
    BOOL isFreshProfile;
    BOOL initialized;
} DSCache;

static DSCache gDSCache = {0};

static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int (*orig_uname)(struct utsname *);
static int (*orig_statfs)(const char *, struct statfs *);
static int (*orig_fstatfs)(int, struct statfs *);

static uint32_t (*orig_dyld_image_count)(void);
static const char * (*orig_dyld_get_image_name)(uint32_t);
static const struct mach_header * (*orig_dyld_get_image_header)(uint32_t);
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t);

static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef);
static OSStatus (*orig_SecItemDelete)(CFDictionaryRef);

#pragma mark - Helpers & Profile Management

static void ds_swizzle_instance(Class cls, SEL orig, SEL swiz) {
    if (!cls) return;
    Method m1 = class_getInstanceMethod(cls, orig);
    Method m2 = class_getInstanceMethod(cls, swiz);
    if (m1 && m2) method_exchangeImplementations(m1, m2);
}

static void ds_swizzle_class(Class cls, SEL orig, SEL swiz) {
    if (!cls) return;
    Method m1 = class_getClassMethod(cls, orig);
    Method m2 = class_getClassMethod(cls, swiz);
    if (m1 && m2) method_exchangeImplementations(m1, m2);
}

static NSString *ds_prefs_dir(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, YES);
    NSString *libDir = paths.firstObject ?: NSTemporaryDirectory();
    return [libDir stringByAppendingPathComponent:@"Preferences"];
}

static NSString *ds_profile_path(void) {
    return [ds_prefs_dir() stringByAppendingPathComponent:@".ds_vault.plist"];
}

static NSString *ds_keychain_path(void) {
    return [ds_prefs_dir() stringByAppendingPathComponent:@".ds_keychain.plist"];
}

static void ds_populate_c_cache(NSDictionary *p, BOOL fresh) {
    const char *hw = [p[@"hwMachine"] UTF8String] ?: "iPhone16,1";
    const char *build = [p[@"osBuild"] UTF8String] ?: "22H90";
    const char *darwin = [p[@"darwin"] UTF8String] ?: "24.6.0";

    strncpy(gDSCache.hwMachine, hw, sizeof(gDSCache.hwMachine) - 1);
    gDSCache.hwMachine[sizeof(gDSCache.hwMachine) - 1] = '\0';

    strncpy(gDSCache.osBuild, build, sizeof(gDSCache.osBuild) - 1);
    gDSCache.osBuild[sizeof(gDSCache.osBuild) - 1] = '\0';

    strncpy(gDSCache.darwin, darwin, sizeof(gDSCache.darwin) - 1);
    gDSCache.darwin[sizeof(gDSCache.darwin) - 1] = '\0';

    gDSCache.bootTimeSec = [p[@"bootTimeSec"] longValue];
    gDSCache.totalDisk = [p[@"totalDisk"] unsignedLongLongValue];
    gDSCache.freeDisk = [p[@"freeDisk"] unsignedLongLongValue];

    NSArray<NSString *> *parts = [p[@"osVer"] componentsSeparatedByString:@"."];
    gDSCache.osMajor = (parts.count > 0) ? [parts[0] integerValue] : 18;
    gDSCache.osMinor = (parts.count > 1) ? [parts[1] integerValue] : 7;
    gDSCache.osPatch = (parts.count > 2) ? [parts[2] integerValue] : 0;

    gDSCache.isFreshProfile = fresh;
    gDSCache.initialized = YES;
}

static NSDictionary *ds_profile(void) {
    static NSDictionary *cached = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *path = ds_profile_path();
        NSDictionary *loaded = [NSDictionary dictionaryWithContentsOfFile:path];
        BOOL fresh = NO;

        if (!loaded || !loaded[@"idfv"] || !loaded[@"osBuild"] || !loaded[@"bootTimeSec"]) {
            fresh = YES;
            NSArray *osProfiles = @[
                @{@"os": @"18.5",   @"build": @"22F76",  @"darwin": @"24.5.0"},
                @{@"os": @"18.6.2", @"build": @"22G100", @"darwin": @"24.6.0"},
                @{@"os": @"18.7.2", @"build": @"22H124", @"darwin": @"24.6.0"},
                @{@"os": @"18.7.8", @"build": @"22H90",  @"darwin": @"24.6.0"}
            ];
            NSDictionary *osPicked = osProfiles[arc4random_uniform((uint32_t)osProfiles.count)];

            NSArray *models = @[@"iPhone14,5", @"iPhone15,2", @"iPhone15,3", @"iPhone16,1", @"iPhone16,2", @"iPhone17,1"];
            NSString *hwMachine = models[arc4random_uniform((uint32_t)models.count)];

            NSArray *names = @[@"iPhone", @"My iPhone", @"iPhone Pro", @"Phone"];
            NSString *devName = names[arc4random_uniform((uint32_t)names.count)];

            NSArray *capacities = @[@(128000000000ULL), @(256000000000ULL), @(512000000000ULL)];
            uint64_t totalDisk = [capacities[arc4random_uniform((uint32_t)capacities.count)] unsignedLongLongValue];
            uint64_t freeDisk = (uint64_t)(totalDisk * (0.25 + (arc4random_uniform(50) / 100.0)));

            long uptimeOffset = (long)(arc4random_uniform(86400 * 7) + 3600);
            long bootTimeSec = (long)time(NULL) - uptimeOffset;

            float battery = (float)(28 + arc4random_uniform(68)) / 100.0f;
            NSInteger batteryState = (arc4random_uniform(10) < 3) ? UIDeviceBatteryStateCharging : UIDeviceBatteryStateUnplugged;

            NSString *osVer = osPicked[@"os"];
            NSString *ua = [NSString stringWithFormat:@"Mozilla/5.0 (iPhone; CPU iPhone OS %@ like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
                            [osVer stringByReplacingOccurrencesOfString:@"." withString:@"_"]];

            loaded = @{
                @"idfv": [[NSUUID UUID] UUIDString],
                @"idfa": [[NSUUID UUID] UUIDString],
                @"hwMachine": hwMachine,
                @"osVer": osVer,
                @"osBuild": osPicked[@"build"],
                @"darwin": osPicked[@"darwin"],
                @"devName": devName,
                @"totalDisk": @(totalDisk),
                @"freeDisk": @(freeDisk),
                @"bootTimeSec": @(bootTimeSec),
                @"battery": @(battery),
                @"batteryState": @(batteryState),
                @"ua": ua
            };

            NSString *dir = ds_prefs_dir();
            [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
            [[NSFileManager defaultManager] removeItemAtPath:ds_keychain_path() error:nil];
            [loaded writeToFile:path atomically:YES];
        }

        ds_populate_c_cache(loaded, fresh);
        cached = loaded;
    });
    return cached;
}

#pragma mark - Keychain Virtualization (Security.framework)

static id ds_kc_lock(void) {
    static NSObject *lock = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ lock = [NSObject new]; });
    return lock;
}

static NSMutableArray<NSMutableDictionary *> *ds_kc_store(void) {
    static NSMutableArray<NSMutableDictionary *> *store = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSArray *saved = [NSArray arrayWithContentsOfFile:ds_keychain_path()];
        store = [NSMutableArray array];
        if ([saved isKindOfClass:[NSArray class]]) {
            for (id entry in saved) {
                if ([entry isKindOfClass:[NSDictionary class]]) {
                    [store addObject:[entry mutableCopy]];
                }
            }
        }
    });
    return store;
}

static void ds_kc_sync(void) {
    NSString *dir = ds_prefs_dir();
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    [ds_kc_store() writeToFile:ds_keychain_path() atomically:YES];
}

static BOOL ds_kc_should_virtualize(NSDictionary *dict) {
    if (!dict) return NO;
    if (dict[(__bridge id)kSecAttrTokenID] != nil) return NO;
    id secClass = dict[(__bridge id)kSecClass];
    if (!secClass) return YES;
    return ([secClass isEqual:(__bridge id)kSecClassGenericPassword] ||
            [secClass isEqual:(__bridge id)kSecClassInternetPassword]);
}

static BOOL ds_kc_is_plist_safe(id val) {
    return ([val isKindOfClass:[NSString class]] ||
            [val isKindOfClass:[NSData class]] ||
            [val isKindOfClass:[NSNumber class]] ||
            [val isKindOfClass:[NSDate class]] ||
            [val isKindOfClass:[NSArray class]] ||
            [val isKindOfClass:[NSDictionary class]]);
}

static NSSet *ds_kc_directive_keys(void) {
    static NSSet *keys = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        keys = [NSSet setWithObjects:
                (__bridge id)kSecReturnData,
                (__bridge id)kSecReturnAttributes,
                (__bridge id)kSecReturnRef,
                (__bridge id)kSecReturnPersistentRef,
                (__bridge id)kSecMatchLimit,
                (__bridge id)kSecMatchCaseInsensitive,
                (__bridge id)kSecMatchSearchList,
                (__bridge id)kSecUseOperationPrompt,
                (__bridge id)kSecUseAuthenticationUI,
                (__bridge id)kSecUseAuthenticationContext,
                (__bridge id)kSecAttrAccessControl,
                (__bridge id)kSecAttrAccessGroup,
                nil];
    });
    return keys;
}

static NSMutableDictionary *ds_kc_extract_record(NSDictionary *attrs) {
    NSMutableDictionary *rec = [NSMutableDictionary dictionary];
    NSSet *skip = ds_kc_directive_keys();
    for (id key in attrs) {
        if (![key isKindOfClass:[NSString class]]) continue;
        if ([skip containsObject:key]) continue;
        id val = attrs[key];
        if (ds_kc_is_plist_safe(val)) {
            rec[key] = val;
        }
    }
    if (!rec[(__bridge id)kSecClass]) {
        rec[(__bridge id)kSecClass] = (__bridge id)kSecClassGenericPassword;
    }
    return rec;
}

static BOOL ds_kc_matches(NSDictionary *item, NSDictionary *query) {
    NSSet *skip = ds_kc_directive_keys();
    for (id key in query) {
        if ([skip containsObject:key]) continue;
        if ([key isEqual:(__bridge id)kSecValueData]) continue;
        id qVal = query[key];
        if ([key isEqual:(__bridge id)kSecAttrSynchronizable] &&
            [qVal isEqual:(__bridge id)kSecAttrSynchronizableAny]) {
            continue;
        }
        id iVal = item[key];
        if (!iVal || ![iVal isEqual:qVal]) {
            return NO;
        }
    }
    return YES;
}

static BOOL ds_kc_is_duplicate(NSDictionary *existing, NSDictionary *incoming) {
    id c1 = existing[(__bridge id)kSecClass] ?: @"";
    id c2 = incoming[(__bridge id)kSecClass] ?: @"";
    if (![c1 isEqual:c2]) return NO;

    NSArray *pkKeys = @[
        (__bridge id)kSecAttrService,
        (__bridge id)kSecAttrAccount,
        (__bridge id)kSecAttrServer,
        (__bridge id)kSecAttrProtocol,
        (__bridge id)kSecAttrPath
    ];
    for (id k in pkKeys) {
        id v1 = existing[k] ?: @"";
        id v2 = incoming[k] ?: @"";
        if (![v1 isEqual:v2]) return NO;
    }
    return YES;
}

static id ds_kc_format_item(NSDictionary *item, NSDictionary *query) {
    BOOL retData = [query[(__bridge id)kSecReturnData] boolValue];
    BOOL retAttrs = [query[(__bridge id)kSecReturnAttributes] boolValue];

    if (retData && !retAttrs) {
        return item[(__bridge id)kSecValueData] ?: [NSData data];
    }
    NSMutableDictionary *out = [item mutableCopy];
    if (!retData) {
        [out removeObjectForKey:(__bridge id)kSecValueData];
    }
    return out;
}

static OSStatus my_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
    NSDictionary *attrs = (__bridge NSDictionary *)attributes;
    if (!ds_kc_should_virtualize(attrs)) {
        return orig_SecItemAdd ? orig_SecItemAdd(attributes, result) : errSecUnimplemented;
    }

    @synchronized(ds_kc_lock()) {
        NSMutableDictionary *rec = ds_kc_extract_record(attrs);
        NSMutableArray<NSMutableDictionary *> *store = ds_kc_store();

        for (NSDictionary *existing in store) {
            if (ds_kc_is_duplicate(existing, rec)) {
                return errSecDuplicateItem;
            }
        }

        NSDate *now = [NSDate date];
        rec[(__bridge id)kSecAttrCreationDate] = now;
        rec[(__bridge id)kSecAttrModificationDate] = now;
        [store addObject:rec];
        ds_kc_sync();

        if (result != NULL) {
            id formatted = ds_kc_format_item(rec, attrs);
            *result = (__bridge_retained CFTypeRef)formatted;
        }
        return errSecSuccess;
    }
}

static OSStatus my_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    NSDictionary *q = (__bridge NSDictionary *)query;
    if (!ds_kc_should_virtualize(q)) {
        return orig_SecItemCopyMatching ? orig_SecItemCopyMatching(query, result) : errSecUnimplemented;
    }

    @synchronized(ds_kc_lock()) {
        NSMutableArray<NSDictionary *> *matched = [NSMutableArray array];
        for (NSDictionary *item in ds_kc_store()) {
            if (ds_kc_matches(item, q)) {
                [matched addObject:item];
            }
        }

        if (matched.count == 0) {
            return errSecItemNotFound;
        }

        if (result != NULL) {
            id limit = q[(__bridge id)kSecMatchLimit];
            if ([limit isEqual:(__bridge id)kSecMatchLimitAll]) {
                NSMutableArray *list = [NSMutableArray arrayWithCapacity:matched.count];
                for (NSDictionary *m in matched) {
                    [list addObject:ds_kc_format_item(m, q)];
                }
                *result = (__bridge_retained CFTypeRef)list;
            } else {
                id single = ds_kc_format_item(matched.firstObject, q);
                *result = (__bridge_retained CFTypeRef)single;
            }
        }
        return errSecSuccess;
    }
}

static OSStatus my_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) {
    NSDictionary *q = (__bridge NSDictionary *)query;
    if (!ds_kc_should_virtualize(q)) {
        return orig_SecItemUpdate ? orig_SecItemUpdate(query, attributesToUpdate) : errSecUnimplemented;
    }

    @synchronized(ds_kc_lock()) {
        NSDictionary *updates = (__bridge NSDictionary *)attributesToUpdate;
        NSMutableDictionary *cleanUpdates = ds_kc_extract_record(updates);
        [cleanUpdates removeObjectForKey:(__bridge id)kSecClass];

        BOOL found = NO;
        for (NSMutableDictionary *item in ds_kc_store()) {
            if (ds_kc_matches(item, q)) {
                [item addEntriesFromDictionary:cleanUpdates];
                item[(__bridge id)kSecAttrModificationDate] = [NSDate date];
                found = YES;
            }
        }

        if (!found) {
            return errSecItemNotFound;
        }
        ds_kc_sync();
        return errSecSuccess;
    }
}

static OSStatus my_SecItemDelete(CFDictionaryRef query) {
    NSDictionary *q = (__bridge NSDictionary *)query;
    if (!ds_kc_should_virtualize(q)) {
        return orig_SecItemDelete ? orig_SecItemDelete(query) : errSecUnimplemented;
    }

    @synchronized(ds_kc_lock()) {
        NSMutableArray<NSMutableDictionary *> *store = ds_kc_store();
        NSMutableIndexSet *toRemove = [NSMutableIndexSet indexSet];

        [store enumerateObjectsUsingBlock:^(NSMutableDictionary *item, NSUInteger idx, BOOL *stop) {
            if (ds_kc_matches(item, q)) {
                [toRemove addIndex:idx];
            }
        }];

        if (toRemove.count == 0) {
            return errSecItemNotFound;
        }
        [store removeObjectsAtIndexes:toRemove];
        ds_kc_sync();
        return errSecSuccess;
    }
}

#pragma mark - _dyld Stealth Hiding (Pure C)

static bool ds_is_hidden_image(const char *path) {
    if (!path) return false;
    const char *blocked[] = {
        "deepspoof", "igamegod", "h5gg", "frida",
        "substrate", "substitute", "ellekit", "cycript", "libhooker"
    };
    size_t nBlocked = sizeof(blocked) / sizeof(blocked[0]);
    for (size_t b = 0; b < nBlocked; b++) {
        const char *needle = blocked[b];
        size_t nlen = strlen(needle);
        for (const char *p = path; *p; p++) {
            size_t k = 0;
            while (k < nlen && p[k]) {
                char c1 = p[k];
                char c2 = needle[k];
                if (c1 >= 'A' && c1 <= 'Z') c1 = (char)(c1 + 32);
                if (c1 != c2) break;
                k++;
            }
            if (k == nlen) return true;
        }
    }
    return false;
}

static uint32_t ds_resolve_dyld_index(uint32_t virtual_idx, uint32_t *out_visible_count) {
    uint32_t real_count = orig_dyld_image_count ? orig_dyld_image_count() : 0;
    uint32_t visible = 0;
    uint32_t mapped = UINT32_MAX;
    for (uint32_t i = 0; i < real_count; i++) {
        const char *name = orig_dyld_get_image_name ? orig_dyld_get_image_name(i) : NULL;
        if (ds_is_hidden_image(name)) {
            continue;
        }
        if (visible == virtual_idx) {
            mapped = i;
        }
        visible++;
    }
    if (out_visible_count) *out_visible_count = visible;
    return mapped;
}

static uint32_t my_dyld_image_count(void) {
    uint32_t visible = 0;
    ds_resolve_dyld_index(0, &visible);
    return visible;
}

static const char *my_dyld_get_image_name(uint32_t image_index) {
    if (!orig_dyld_get_image_name) return NULL;
    uint32_t real_idx = ds_resolve_dyld_index(image_index, NULL);
    if (real_idx == UINT32_MAX) return NULL;
    return orig_dyld_get_image_name(real_idx);
}

static const struct mach_header *my_dyld_get_image_header(uint32_t image_index) {
    if (!orig_dyld_get_image_header) return NULL;
    uint32_t real_idx = ds_resolve_dyld_index(image_index, NULL);
    if (real_idx == UINT32_MAX) return NULL;
    return orig_dyld_get_image_header(real_idx);
}

static intptr_t my_dyld_get_image_vmaddr_slide(uint32_t image_index) {
    if (!orig_dyld_get_image_vmaddr_slide) return 0;
    uint32_t real_idx = ds_resolve_dyld_index(image_index, NULL);
    if (real_idx == UINT32_MAX) return 0;
    return orig_dyld_get_image_vmaddr_slide(real_idx);
}

#pragma mark - C Level Hooks (sysctl, uname, statfs)

static int ds_write_cstr(const char *val, void *oldp, size_t *oldlenp) {
    size_t len = strlen(val) + 1;
    if (oldp == NULL) {
        *oldlenp = len;
        return 0;
    }
    if (*oldlenp < len) {
        *oldlenp = len;
        errno = ENOMEM;
        return -1;
    }
    memcpy(oldp, val, len);
    *oldlenp = len;
    return 0;
}

static int ds_write_boottime(long sec, void *oldp, size_t *oldlenp) {
    size_t len = sizeof(struct timeval);
    if (oldp == NULL) {
        *oldlenp = len;
        return 0;
    }
    if (*oldlenp < len) {
        *oldlenp = len;
        errno = ENOMEM;
        return -1;
    }
    struct timeval *bt = (struct timeval *)oldp;
    bt->tv_sec = sec;
    bt->tv_usec = 0;
    *oldlenp = len;
    return 0;
}

static int my_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (gDSCache.initialized && name != NULL && oldlenp != NULL && newp == NULL && newlen == 0) {
        if (strcmp(name, "hw.machine") == 0 || strcmp(name, "hw.model") == 0) {
            return ds_write_cstr(gDSCache.hwMachine, oldp, oldlenp);
        } else if (strcmp(name, "kern.osversion") == 0) {
            return ds_write_cstr(gDSCache.osBuild, oldp, oldlenp);
        } else if (strcmp(name, "kern.osrelease") == 0) {
            return ds_write_cstr(gDSCache.darwin, oldp, oldlenp);
        } else if (strcmp(name, "kern.boottime") == 0) {
            return ds_write_boottime(gDSCache.bootTimeSec, oldp, oldlenp);
        }
    }
    return orig_sysctlbyname ? orig_sysctlbyname(name, oldp, oldlenp, newp, newlen) : -1;
}

static int my_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (gDSCache.initialized && name != NULL && namelen >= 2 && oldlenp != NULL && newp == NULL && newlen == 0) {
        if (name[0] == CTL_HW && (name[1] == HW_MACHINE || name[1] == HW_MODEL)) {
            return ds_write_cstr(gDSCache.hwMachine, oldp, oldlenp);
        } else if (name[0] == CTL_KERN && name[1] == KERN_BOOTTIME) {
            return ds_write_boottime(gDSCache.bootTimeSec, oldp, oldlenp);
        } else if (name[0] == CTL_KERN && name[1] == KERN_OSRELEASE) {
            return ds_write_cstr(gDSCache.darwin, oldp, oldlenp);
        } else if (name[0] == CTL_KERN && name[1] == KERN_OSVERSION) {
            return ds_write_cstr(gDSCache.osBuild, oldp, oldlenp);
        } else if (name[0] == CTL_KERN && name[1] == KERN_PROC && namelen >= 4 && name[2] == KERN_PROC_PID) {
            int ret = orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
            if (ret == 0 && oldp != NULL && *oldlenp >= sizeof(struct kinfo_proc)) {
                struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
                kp->kp_proc.p_flag &= ~P_TRACED;
            }
            return ret;
        }
    }
    return orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
}

static int my_uname(struct utsname *u) {
    int ret = orig_uname ? orig_uname(u) : -1;
    if (ret == 0 && u != NULL && gDSCache.initialized) {
        strncpy(u->machine, gDSCache.hwMachine, sizeof(u->machine) - 1);
        u->machine[sizeof(u->machine) - 1] = '\0';
        strncpy(u->release, gDSCache.darwin, sizeof(u->release) - 1);
        u->release[sizeof(u->release) - 1] = '\0';
        strncpy(u->nodename, "iPhone.local", sizeof(u->nodename) - 1);
        u->nodename[sizeof(u->nodename) - 1] = '\0';
    }
    return ret;
}

static void ds_patch_statfs(struct statfs *buf) {
    if (!buf || !gDSCache.initialized || buf->f_bsize == 0) return;
    uint64_t bsize = (uint64_t)buf->f_bsize;
    uint64_t currentBytes = buf->f_blocks * bsize;
    if (currentBytes > 1000000000ULL) {
        buf->f_blocks = gDSCache.totalDisk / bsize;
        uint64_t freeBlocks = gDSCache.freeDisk / bsize;
        buf->f_bfree = freeBlocks;
        buf->f_bavail = freeBlocks;
    }
}

static int my_statfs(const char *path, struct statfs *buf) {
    int ret = orig_statfs ? orig_statfs(path, buf) : -1;
    if (ret == 0) ds_patch_statfs(buf);
    return ret;
}

static int my_fstatfs(int fd, struct statfs *buf) {
    int ret = orig_fstatfs ? orig_fstatfs(fd, buf) : -1;
    if (ret == 0) ds_patch_statfs(buf);
    return ret;
}

#pragma mark - Objective-C Hooks

@implementation UIDevice (DeepSpoof)
- (NSUUID *)ds_identifierForVendor {
    return [[NSUUID alloc] initWithUUIDString:ds_profile()[@"idfv"]];
}
- (NSString *)ds_name {
    return ds_profile()[@"devName"];
}
- (NSString *)ds_systemVersion {
    return ds_profile()[@"osVer"];
}
- (float)ds_batteryLevel {
    return [ds_profile()[@"battery"] floatValue];
}
- (UIDeviceBatteryState)ds_batteryState {
    return (UIDeviceBatteryState)[ds_profile()[@"batteryState"] integerValue];
}
@end

@implementation ASIdentifierManager (DeepSpoof)
- (NSUUID *)ds_advertisingIdentifier {
    return [[NSUUID alloc] initWithUUIDString:ds_profile()[@"idfa"]];
}
@end

@implementation NSProcessInfo (DeepSpoof)
- (NSTimeInterval)ds_systemUptime {
    if (gDSCache.initialized && gDSCache.bootTimeSec > 0) {
        NSTimeInterval diff = (NSTimeInterval)((long)time(NULL) - gDSCache.bootTimeSec);
        if (diff > 0) return diff;
    }
    return [self ds_systemUptime];
}
- (NSOperatingSystemVersion)ds_operatingSystemVersion {
    if (gDSCache.initialized) {
        NSOperatingSystemVersion v = { gDSCache.osMajor, gDSCache.osMinor, gDSCache.osPatch };
        return v;
    }
    return [self ds_operatingSystemVersion];
}
- (NSString *)ds_hostName {
    return @"iPhone.local";
}
@end

@implementation NSFileManager (DeepSpoof)
- (NSDictionary<NSFileAttributeKey, id> *)ds_attributesOfFileSystemForPath:(NSString *)path error:(NSError * _Nullable *)error {
    NSDictionary *orig = [self ds_attributesOfFileSystemForPath:path error:error];
    if (!orig) return nil;
    NSMutableDictionary *mod = [orig mutableCopy];
    mod[NSFileSystemSize] = ds_profile()[@"totalDisk"];
    mod[NSFileSystemFreeSize] = ds_profile()[@"freeDisk"];
    return mod;
}
@end

@implementation NSURLSessionConfiguration (DeepSpoof)
+ (NSURLSessionConfiguration *)ds_defaultSessionConfiguration {
    NSURLSessionConfiguration *cfg = [self ds_defaultSessionConfiguration];
    NSMutableDictionary *headers = cfg.HTTPAdditionalHeaders ? [cfg.HTTPAdditionalHeaders mutableCopy] : [NSMutableDictionary dictionary];
    if (!headers[@"User-Agent"]) headers[@"User-Agent"] = ds_profile()[@"ua"];
    cfg.HTTPAdditionalHeaders = headers;
    return cfg;
}
+ (NSURLSessionConfiguration *)ds_ephemeralSessionConfiguration {
    NSURLSessionConfiguration *cfg = [self ds_ephemeralSessionConfiguration];
    NSMutableDictionary *headers = cfg.HTTPAdditionalHeaders ? [cfg.HTTPAdditionalHeaders mutableCopy] : [NSMutableDictionary dictionary];
    if (!headers[@"User-Agent"]) headers[@"User-Agent"] = ds_profile()[@"ua"];
    cfg.HTTPAdditionalHeaders = headers;
    return cfg;
}
@end

#pragma mark - UI/UX Overlay & Live Inspector

@interface DSOverlayWindow : UIWindow
@end

@implementation DSOverlayWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self || hit == self.rootViewController.view) {
        return nil;
    }
    return hit;
}
@end

static UIWindowScene *ds_active_scene(void) {
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]] &&
            scene.activationState == UISceneActivationStateForegroundActive) {
            return (UIWindowScene *)scene;
        }
    }
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            return (UIWindowScene *)scene;
        }
    }
    return nil;
}

static NSString *ds_live_report(void) {
    char hwBuf[64] = {0};
    size_t hwLen = sizeof(hwBuf);
    sysctlbyname("hw.machine", hwBuf, &hwLen, NULL, 0);

    char buildBuf[32] = {0};
    size_t buildLen = sizeof(buildBuf);
    sysctlbyname("kern.osversion", buildBuf, &buildLen, NULL, 0);

    struct utsname u;
    memset(&u, 0, sizeof(u));
    uname(&u);

    struct statfs sfs;
    memset(&sfs, 0, sizeof(sfs));
    statfs(NSHomeDirectory().UTF8String, &sfs);
    double sfsTotalGB = ((double)sfs.f_blocks * (double)sfs.f_bsize) / 1e9;
    double sfsFreeGB = ((double)sfs.f_bavail * (double)sfs.f_bsize) / 1e9;

    // Self-test _dyld stealth visibility
    BOOL dylibLeaked = NO;
    uint32_t visCount = _dyld_image_count();
    for (uint32_t i = 0; i < visCount; i++) {
        const char *img = _dyld_get_image_name(i);
        if (img && (strstr(img, "DeepSpoof") || strstr(img, "iGameGod"))) {
            dylibLeaked = YES;
            break;
        }
    }

    NSUInteger kcCount = 0;
    @synchronized(ds_kc_lock()) {
        kcCount = ds_kc_store().count;
    }

    UIDevice *dev = [UIDevice currentDevice];
    NSOperatingSystemVersion osV = [NSProcessInfo processInfo].operatingSystemVersion;
    NSString *idfv = dev.identifierForVendor.UUIDString ?: @"nil";
    NSString *idfa = [ASIdentifierManager sharedManager].advertisingIdentifier.UUIDString ?: @"nil";
    NSTimeInterval uptimeHrs = [NSProcessInfo processInfo].systemUptime / 3600.0;
    BOOL vaultExists = [[NSFileManager defaultManager] fileExistsAtPath:ds_profile_path()];

    return [NSString stringWithFormat:
            @"Vault: %@\n"
            @"Keychain: Virtualized (%lu items)\n"
            @"_dyld Stealth: %@ (%u imgs)\n"
            @"Model (sysctl): %s\n"
            @"Build / Kernel: %s / %s\n"
            @"iOS: %@ (%ld.%ld.%ld)\n"
            @"Uptime: %.1f hrs | Bat: %.0f%%\n"
            @"Disk (statfs): %.1f / %.0f GB\n"
            @"IDFV:\n%@\n"
            @"IDFA:\n%@",
            vaultExists ? @"Active" : @"Missing!",
            (unsigned long)kcCount,
            dylibLeaked ? @"LEAKED!" : @"Hidden OK", visCount,
            hwBuf, buildBuf, u.release,
            dev.systemVersion, (long)osV.majorVersion, (long)osV.minorVersion, (long)osV.patchVersion,
            uptimeHrs, dev.batteryLevel * 100.0f,
            sfsFreeGB, sfsTotalGB,
            idfv, idfa];
}

@interface DSOverlayHandler : NSObject
@property (nonatomic, strong) DSOverlayWindow *overlayWindow;
@property (nonatomic, strong) UIButton *floatingBtn;
+ (instancetype)shared;
- (void)attachOverlayWithRetries:(NSInteger)retriesLeft;
@end

@implementation DSOverlayHandler

+ (instancetype)shared {
    static DSOverlayHandler *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ inst = [DSOverlayHandler new]; });
    return inst;
}

- (void)attachOverlayWithRetries:(NSInteger)retriesLeft {
    if (self.overlayWindow) return;

    UIWindowScene *scene = ds_active_scene();
    if (!scene) {
        if (retriesLeft > 0) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                [self attachOverlayWithRetries:retriesLeft - 1];
            });
        }
        return;
    }

    DSOverlayWindow *win = [[DSOverlayWindow alloc] initWithWindowScene:scene];
    win.windowLevel = UIWindowLevelAlert + 50;
    win.backgroundColor = [UIColor clearColor];

    UIViewController *rootVC = [UIViewController new];
    rootVC.view.backgroundColor = [UIColor clearColor];
    win.rootViewController = rootVC;

    CGFloat btnSize = 40.0;
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.frame = CGRectMake(win.bounds.size.width - btnSize - 12, 140, btnSize, btnSize);
    btn.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.84];
    btn.layer.cornerRadius = btnSize / 2.0;
    btn.layer.borderWidth = 1.5;
    btn.layer.borderColor = [UIColor colorWithRed:0.35 green:1.0 blue:0.6 alpha:0.9].CGColor;
    [btn setTitle:@"DS" forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor colorWithRed:0.35 green:1.0 blue:0.6 alpha:1.0] forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightBold];

    [btn addTarget:self action:@selector(showInspector) forControlEvents:UIControlEventTouchUpInside];
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleDrag:)];
    [btn addGestureRecognizer:pan];

    [rootVC.view addSubview:btn];
    win.hidden = NO;

    self.floatingBtn = btn;
    self.overlayWindow = win;
    [self showStartupToastOnWindow:win];
}

- (void)handleDrag:(UIPanGestureRecognizer *)pan {
    UIView *v = pan.view;
    if (!v || !self.overlayWindow) return;
    CGPoint t = [pan translationInView:self.overlayWindow];
    v.center = CGPointMake(v.center.x + t.x, v.center.y + t.y);
    [pan setTranslation:CGPointZero inView:self.overlayWindow];
}

- (void)showStartupToastOnWindow:(UIWindow *)win {
    char hwBuf[64] = {0};
    size_t hwLen = sizeof(hwBuf);
    sysctlbyname("hw.machine", hwBuf, &hwLen, NULL, 0);

    NSString *idfvFull = [UIDevice currentDevice].identifierForVendor.UUIDString ?: @"--------";
    NSString *idfvShort = (idfvFull.length >= 8) ? [idfvFull substringToIndex:8] : idfvFull;
    NSString *text = [NSString stringWithFormat:@"  DeepSpoof MAX  •  %s  •  iOS %@  •  %@  ",
                      hwBuf, [UIDevice currentDevice].systemVersion, idfvShort];

    UILabel *toast = [[UILabel alloc] init];
    toast.text = text;
    toast.textColor = [UIColor colorWithRed:0.35 green:1.0 blue:0.6 alpha:1.0];
    toast.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.88];
    toast.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightSemibold];
    toast.textAlignment = NSTextAlignmentCenter;
    toast.layer.cornerRadius = 14;
    toast.layer.masksToBounds = YES;
    toast.alpha = 0.0;

    [toast sizeToFit];
    CGFloat width = MIN(toast.frame.size.width + 16, win.bounds.size.width - 32);
    CGFloat topInset = win.safeAreaInsets.top + 8;
    toast.frame = CGRectMake((win.bounds.size.width - width) / 2.0, topInset, width, 28);
    [win.rootViewController.view addSubview:toast];

    [UIView animateWithDuration:0.3 animations:^{
        toast.alpha = 1.0;
    } completion:^(BOOL finished) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [UIView animateWithDuration:0.4 animations:^{
                toast.alpha = 0.0;
            } completion:^(BOOL done) {
                [toast removeFromSuperview];
            }];
        });
    }];
}

- (void)showInspector {
    UIViewController *vc = self.overlayWindow.rootViewController;
    if (!vc || vc.presentedViewController) return;

    NSString *report = ds_live_report();
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"DeepSpoof Max Check"
                                                                   message:report
                                                            preferredStyle:UIAlertControllerStyleAlert];

    [alert addAction:[UIAlertAction actionWithTitle:@"Copy Report" style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
        [UIPasteboard generalPasteboard].string = report;
    }]];

    [alert addAction:[UIAlertAction actionWithTitle:@"Reroll All & Close" style:UIAlertActionStyleDestructive handler:^(UIAlertAction * _Nonnull action) {
        [[NSFileManager defaultManager] removeItemAtPath:ds_profile_path() error:nil];
        [[NSFileManager defaultManager] removeItemAtPath:ds_keychain_path() error:nil];
        [UIPasteboard generalPasteboard].strings = @[];
        exit(0);
    }]];

    [alert addAction:[UIAlertAction actionWithTitle:@"Close" style:UIAlertActionStyleCancel handler:nil]];
    [vc presentViewController:alert animated:YES completion:nil];
}

@end

static void ds_setup_ui(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [[DSOverlayHandler shared] attachOverlayWithRetries:10];
    });
}

#pragma mark - Constructor

__attribute__((constructor))
static void DeepSpoofBoot(void) {
    ds_profile();

    struct rebinding rebs[] = {
        {"sysctlbyname", (void *)my_sysctlbyname, (void **)&orig_sysctlbyname},
        {"sysctl", (void *)my_sysctl, (void **)&orig_sysctl},
        {"uname", (void *)my_uname, (void **)&orig_uname},
        {"statfs", (void *)my_statfs, (void **)&orig_statfs},
        {"fstatfs", (void *)my_fstatfs, (void **)&orig_fstatfs},
        {"_dyld_image_count", (void *)my_dyld_image_count, (void **)&orig_dyld_image_count},
        {"_dyld_get_image_name", (void *)my_dyld_get_image_name, (void **)&orig_dyld_get_image_name},
        {"_dyld_get_image_header", (void *)my_dyld_get_image_header, (void **)&orig_dyld_get_image_header},
        {"_dyld_get_image_vmaddr_slide", (void *)my_dyld_get_image_vmaddr_slide, (void **)&orig_dyld_get_image_vmaddr_slide},
        {"SecItemAdd", (void *)my_SecItemAdd, (void **)&orig_SecItemAdd},
        {"SecItemCopyMatching", (void *)my_SecItemCopyMatching, (void **)&orig_SecItemCopyMatching},
        {"SecItemUpdate", (void *)my_SecItemUpdate, (void **)&orig_SecItemUpdate},
        {"SecItemDelete", (void *)my_SecItemDelete, (void **)&orig_SecItemDelete}
    };
    rebind_symbols(rebs, sizeof(rebs) / sizeof(rebs[0]));

    ds_swizzle_instance([UIDevice class], @selector(identifierForVendor), @selector(ds_identifierForVendor));
    ds_swizzle_instance([UIDevice class], @selector(name), @selector(ds_name));
    ds_swizzle_instance([UIDevice class], @selector(systemVersion), @selector(ds_systemVersion));
    ds_swizzle_instance([UIDevice class], @selector(batteryLevel), @selector(ds_batteryLevel));
    ds_swizzle_instance([UIDevice class], @selector(batteryState), @selector(ds_batteryState));

    ds_swizzle_instance([ASIdentifierManager class], @selector(advertisingIdentifier), @selector(ds_advertisingIdentifier));
    ds_swizzle_instance([NSProcessInfo class], @selector(systemUptime), @selector(ds_systemUptime));
    ds_swizzle_instance([NSProcessInfo class], @selector(operatingSystemVersion), @selector(ds_operatingSystemVersion));
    ds_swizzle_instance([NSProcessInfo class], @selector(hostName), @selector(ds_hostName));
    ds_swizzle_instance([NSFileManager class], @selector(attributesOfFileSystemForPath:error:), @selector(ds_attributesOfFileSystemForPath:error:));

    ds_swizzle_class([NSURLSessionConfiguration class], @selector(defaultSessionConfiguration), @selector(ds_defaultSessionConfiguration));
    ds_swizzle_class([NSURLSessionConfiguration class], @selector(ephemeralSessionConfiguration), @selector(ds_ephemeralSessionConfiguration));

    if (gDSCache.isFreshProfile) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [UIPasteboard generalPasteboard].strings = @[];
        });
    }

    ds_setup_ui();
}
