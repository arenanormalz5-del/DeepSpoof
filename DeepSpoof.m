#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <AdSupport/AdSupport.h>
#import <objc/runtime.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <string.h>
#import <stdlib.h>
#import <errno.h>
#import <time.h>
#import "fishhook.h"

typedef struct {
    char hwMachine[32];
    char osBuild[16];
    char darwin[16];
    long bootTimeSec;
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

            NSString *dir = [path stringByDeletingLastPathComponent];
            [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
            [loaded writeToFile:path atomically:YES];
        }

        ds_populate_c_cache(loaded, fresh);
        cached = loaded;
    });
    return cached;
}

#pragma mark - C Level Hooks (fishhook, Pure C)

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

static UIWindow *ds_key_window(void) {
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]] &&
            scene.activationState == UISceneActivationStateForegroundActive) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            for (UIWindow *w in ws.windows) {
                if (w.isKeyWindow) return w;
            }
            if (ws.windows.firstObject) return ws.windows.firstObject;
        }
    }
    return nil;
}

static UIViewController *ds_top_vc(UIViewController *root) {
    while (root.presentedViewController) {
        root = root.presentedViewController;
    }
    return root;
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

    UIDevice *dev = [UIDevice currentDevice];
    NSOperatingSystemVersion osV = [NSProcessInfo processInfo].operatingSystemVersion;
    NSString *idfv = dev.identifierForVendor.UUIDString ?: @"nil";
    NSString *idfa = [ASIdentifierManager sharedManager].advertisingIdentifier.UUIDString ?: @"nil";
    NSTimeInterval uptimeHrs = [NSProcessInfo processInfo].systemUptime / 3600.0;

    NSDictionary *fs = [[NSFileManager defaultManager] attributesOfFileSystemForPath:NSHomeDirectory() error:nil];
    double totalGB = [fs[NSFileSystemSize] doubleValue] / 1e9;
    double freeGB = [fs[NSFileSystemFreeSize] doubleValue] / 1e9;

    BOOL vaultExists = [[NSFileManager defaultManager] fileExistsAtPath:ds_profile_path()];

    return [NSString stringWithFormat:
            @"Vault: %@\n"
            @"Model (sysctl): %s\n"
            @"Build / Kernel: %s / %s\n"
            @"iOS (UIDevice): %@\n"
            @"iOS (ProcessInfo): %ld.%ld.%ld\n"
            @"Name: %@\n"
            @"Battery: %.0f%%\n"
            @"Uptime: %.1f hrs\n"
            @"Disk: %.1f / %.0f GB\n"
            @"IDFV:\n%@\n"
            @"IDFA:\n%@",
            vaultExists ? @"Active (.ds_vault.plist)" : @"Missing!",
            hwBuf, buildBuf, u.release,
            dev.systemVersion,
            (long)osV.majorVersion, (long)osV.minorVersion, (long)osV.patchVersion,
            dev.name,
            dev.batteryLevel * 100.0f, uptimeHrs, freeGB, totalGB,
            idfv, idfa];
}

@interface DSOverlayHandler : NSObject
+ (instancetype)shared;
- (void)showInspector;
- (void)showStartupToast;
@end

@implementation DSOverlayHandler

+ (instancetype)shared {
    static DSOverlayHandler *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ inst = [DSOverlayHandler new]; });
    return inst;
}

- (void)showStartupToast {
    UIWindow *win = ds_key_window();
    if (!win) return;

    char hwBuf[64] = {0};
    size_t hwLen = sizeof(hwBuf);
    sysctlbyname("hw.machine", hwBuf, &hwLen, NULL, 0);

    NSString *idfvFull = [UIDevice currentDevice].identifierForVendor.UUIDString ?: @"--------";
    NSString *idfvShort = (idfvFull.length >= 8) ? [idfvFull substringToIndex:8] : idfvFull;
    NSString *text = [NSString stringWithFormat:@"  DeepSpoof ON  •  %s  •  iOS %@  •  %@  ",
                      hwBuf, [UIDevice currentDevice].systemVersion, idfvShort];

    UILabel *toast = [[UILabel alloc] init];
    toast.text = text;
    toast.textColor = [UIColor colorWithRed:0.35 green:1.0 blue:0.6 alpha:1.0];
    toast.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.85];
    toast.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightSemibold];
    toast.textAlignment = NSTextAlignmentCenter;
    toast.layer.cornerRadius = 14;
    toast.layer.masksToBounds = YES;
    toast.alpha = 0.0;

    [toast sizeToFit];
    CGFloat width = MIN(toast.frame.size.width + 16, win.bounds.size.width - 32);
    CGFloat topInset = win.safeAreaInsets.top + 8;
    toast.frame = CGRectMake((win.bounds.size.width - width) / 2.0, topInset, width, 28);
    [win addSubview:toast];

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
    UIWindow *win = ds_key_window();
    UIViewController *vc = ds_top_vc(win.rootViewController);
    if (!vc || [vc isKindOfClass:[UIAlertController class]]) return;

    NSString *report = ds_live_report();
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"DeepSpoof Live Check"
                                                                   message:report
                                                            preferredStyle:UIAlertControllerStyleAlert];

    [alert addAction:[UIAlertAction actionWithTitle:@"Copy Report" style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
        [UIPasteboard generalPasteboard].string = report;
    }]];

    [alert addAction:[UIAlertAction actionWithTitle:@"Reroll & Close App" style:UIAlertActionStyleDestructive handler:^(UIAlertAction * _Nonnull action) {
        [[NSFileManager defaultManager] removeItemAtPath:ds_profile_path() error:nil];
        exit(0);
    }]];

    [alert addAction:[UIAlertAction actionWithTitle:@"Close" style:UIAlertActionStyleCancel handler:nil]];
    [vc presentViewController:alert animated:YES completion:nil];
}

@end

static void ds_setup_ui(void) {
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification * _Nonnull note) {
        static dispatch_once_t uiOnce;
        dispatch_once(&uiOnce, ^{
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                UIWindow *win = ds_key_window();
                if (win) {
                    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:[DSOverlayHandler shared]
                                                                                          action:@selector(showInspector)];
                    tap.numberOfTouchesRequired = 3;
                    tap.numberOfTapsRequired = 2;
                    tap.cancelsTouchesInView = NO;
                    [win addGestureRecognizer:tap];
                }
                [[DSOverlayHandler shared] showStartupToast];
            });
        });
    }];
}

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
