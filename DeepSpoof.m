#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <AdSupport/AdSupport.h>
#import <objc/runtime.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <string.h>
#import "fishhook.h"

static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int (*orig_uname)(struct utsname *);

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

static NSString *ds_profile_path(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, YES);
    NSString *libDir = paths.firstObject ?: NSTemporaryDirectory();
    return [libDir stringByAppendingPathComponent:@"Preferences/.ds_vault.plist"];
}

static NSDictionary *ds_profile(void) {
    static NSDictionary *cached = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *path = ds_profile_path();
        NSDictionary *loaded = [NSDictionary dictionaryWithContentsOfFile:path];

        if (!loaded || !loaded[@"idfv"]) {
            // ตารางจับคู่เวอร์ชัน iOS + Build + Darwin Kernel ให้ตรงความจริง 100%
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

            double uptimeOffset = (double)(arc4random_uniform(86400 * 7) + 3600);
            long bootTimeSec = (long)[[NSDate date] timeIntervalSince1970] - (long)uptimeOffset;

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
                @"uptimeOffset": @(uptimeOffset),
                @"bootTimeSec": @(bootTimeSec),
                @"battery": @(battery),
                @"batteryState": @(batteryState),
                @"ua": ua
            };

            NSString *dir = [path stringByDeletingLastPathComponent];
            [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
            [loaded writeToFile:path atomically:YES];
        }
        cached = loaded;
    });
    return cached;
}

#pragma mark - C Level Hooks (fishhook)

static int my_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int ret = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (ret == 0 && name != NULL && oldlenp != NULL) {
        if (strcmp(name, "hw.machine") == 0 || strcmp(name, "hw.model") == 0) {
            const char *val = [ds_profile()[@"hwMachine"] UTF8String];
            size_t len = strlen(val) + 1;
            if (oldp != NULL && *oldlenp >= len) memcpy(oldp, val, len);
            *oldlenp = len;
        } else if (strcmp(name, "kern.osversion") == 0) {
            const char *val = [ds_profile()[@"osBuild"] UTF8String];
            size_t len = strlen(val) + 1;
            if (oldp != NULL && *oldlenp >= len) memcpy(oldp, val, len);
            *oldlenp = len;
        } else if (strcmp(name, "kern.osrelease") == 0) {
            const char *val = [ds_profile()[@"darwin"] UTF8String];
            size_t len = strlen(val) + 1;
            if (oldp != NULL && *oldlenp >= len) memcpy(oldp, val, len);
            *oldlenp = len;
        } else if (strcmp(name, "kern.boottime") == 0) {
            if (oldp != NULL && *oldlenp >= sizeof(struct timeval)) {
                struct timeval *bt = (struct timeval *)oldp;
                bt->tv_sec = [ds_profile()[@"bootTimeSec"] longValue];
                bt->tv_usec = 0;
            }
        }
    }
    return ret;
}

static int my_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int ret = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (ret == 0 && name != NULL && namelen >= 2 && oldlenp != NULL) {
        if (name[0] == CTL_HW && (name[1] == HW_MACHINE || name[1] == HW_MODEL)) {
            const char *val = [ds_profile()[@"hwMachine"] UTF8String];
            size_t len = strlen(val) + 1;
            if (oldp != NULL && *oldlenp >= len) memcpy(oldp, val, len);
            *oldlenp = len;
        } else if (name[0] == CTL_KERN && name[1] == KERN_BOOTTIME) {
            if (oldp != NULL && *oldlenp >= sizeof(struct timeval)) {
                struct timeval *bt = (struct timeval *)oldp;
                bt->tv_sec = [ds_profile()[@"bootTimeSec"] longValue];
                bt->tv_usec = 0;
            }
        } else if (name[0] == CTL_KERN && name[1] == KERN_OSRELEASE) {
            const char *val = [ds_profile()[@"darwin"] UTF8String];
            size_t len = strlen(val) + 1;
            if (oldp != NULL && *oldlenp >= len) memcpy(oldp, val, len);
            *oldlenp = len;
        }
    }
    return ret;
}

static int my_uname(struct utsname *u) {
    int ret = orig_uname(u);
    if (ret == 0 && u != NULL) {
        const char *machine = [ds_profile()[@"hwMachine"] UTF8String];
        const char *release = [ds_profile()[@"darwin"] UTF8String];
        strncpy(u->machine, machine, sizeof(u->machine) - 1);
        u->machine[sizeof(u->machine) - 1] = '\0';
        strncpy(u->release, release, sizeof(u->release) - 1);
        u->release[sizeof(u->release) - 1] = '\0';
        strncpy(u->nodename, "iPhone.local", sizeof(u->nodename) - 1);
        u->nodename[sizeof(u->nodename) - 1] = '\0';
    }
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
    return [self ds_systemUptime] + [ds_profile()[@"uptimeOffset"] doubleValue];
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

#pragma mark - Constructor

__attribute__((constructor))
static void DeepSpoofBoot(void) {
    ds_profile();

    struct rebinding rebs[] = {
        {"sysctlbyname", (void *)my_sysctlbyname, (void **)&orig_sysctlbyname},
        {"sysctl", (void *)my_sysctl, (void **)&orig_sysctl},
        {"uname", (void *)my_uname, (void **)&orig_uname}
    };
    rebind_symbols(rebs, 3);

    ds_swizzle_instance([UIDevice class], @selector(identifierForVendor), @selector(ds_identifierForVendor));
    ds_swizzle_instance([UIDevice class], @selector(name), @selector(ds_name));
    ds_swizzle_instance([UIDevice class], @selector(systemVersion), @selector(ds_systemVersion));
    ds_swizzle_instance([UIDevice class], @selector(batteryLevel), @selector(ds_batteryLevel));
    ds_swizzle_instance([UIDevice class], @selector(batteryState), @selector(ds_batteryState));

    ds_swizzle_instance([ASIdentifierManager class], @selector(advertisingIdentifier), @selector(ds_advertisingIdentifier));
    ds_swizzle_instance([NSProcessInfo class], @selector(systemUptime), @selector(ds_systemUptime));
    ds_swizzle_instance([NSProcessInfo class], @selector(hostName), @selector(ds_hostName));
    ds_swizzle_instance([NSFileManager class], @selector(attributesOfFileSystemForPath:error:), @selector(ds_attributesOfFileSystemForPath:error:));

    ds_swizzle_class([NSURLSessionConfiguration class], @selector(defaultSessionConfiguration), @selector(ds_defaultSessionConfiguration));
    ds_swizzle_class([NSURLSessionConfiguration class], @selector(ephemeralSessionConfiguration), @selector(ds_ephemeralSessionConfiguration));

    dispatch_async(dispatch_get_main_queue(), ^{
        [UIPasteboard generalPasteboard].strings = @[];
    });
}
