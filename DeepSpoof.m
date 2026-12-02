#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <AdSupport/AdSupport.h>
#import <objc/runtime.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <string.h>
#import "fishhook.h"

static NSString * const kDSPrefix = @"__ds_v2_";

// เก็บ Pointer ฟังก์ชัน C ต้นฉบับ
static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int (*orig_uname)(struct utsname *);

static void ds_swizzle(Class cls, SEL orig, SEL swiz) {
    if (!cls) return;
    Method m1 = class_getInstanceMethod(cls, orig);
    Method m2 = class_getInstanceMethod(cls, swiz);
    if (m1 && m2) {
        method_exchangeImplementations(m1, m2);
    }
}

static NSDictionary *ds_profile(void) {
    static NSDictionary *cached = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        NSString *idfv = [ud stringForKey:[kDSPrefix stringByAppendingString:@"idfv"]];

        if (!idfv) {
            // สุ่มโปรไฟล์เครื่องใหม่ทั้งหมดหลังโดน App Reset
            idfv = [[NSUUID UUID] UUIDString];
            NSString *idfa = [[NSUUID UUID] UUIDString];

            NSArray *models = @[@"iPhone14,5", @"iPhone15,2", @"iPhone15,3", @"iPhone16,1", @"iPhone16,2", @"iPhone17,1"];
            NSString *hwMachine = models[arc4random_uniform((uint32_t)models.count)];

            NSArray *iosVersions = @[@"18.4.1", @"18.5", @"18.6.2", @"18.7.2", @"18.7.8"];
            NSString *osVer = iosVersions[arc4random_uniform((uint32_t)iosVersions.count)];

            NSArray *names = @[@"iPhone", @"My iPhone", @"iPhone Pro", @"Phone"];
            NSString *devName = names[arc4random_uniform((uint32_t)names.count)];

            // สุ่มความจุเครื่อง 128GB / 256GB / 512GB (หน่วย Byte)
            NSArray *capacities = @[
                @(128000000000ULL),
                @(256000000000ULL),
                @(512000000000ULL)
            ];
            uint64_t totalDisk = [capacities[arc4random_uniform((uint32_t)capacities.count)] unsignedLongLongValue];
            uint64_t freeDisk = (uint64_t)(totalDisk * (0.25 + (arc4random_uniform(50) / 100.0)));

            // สุ่ม Uptime Offset (1 ชม. ถึง 7 วัน) และ BootTime ย้อนหลัง
            double uptimeOffset = (double)(arc4random_uniform(86400 * 7) + 3600);
            long bootTimeSec = (long)[[NSDate date] timeIntervalSince1970] - (long)uptimeOffset;

            float battery = (float)(28 + arc4random_uniform(68)) / 100.0f;
            NSInteger batteryState = (arc4random_uniform(10) < 3) ? UIDeviceBatteryStateCharging : UIDeviceBatteryStateUnplugged;

            NSString *ua = [NSString stringWithFormat:@"Mozilla/5.0 (iPhone; CPU iPhone OS %@ like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
                            [osVer stringByReplacingOccurrencesOfString:@"." withString:@"_"]];

            [ud setObject:idfv forKey:[kDSPrefix stringByAppendingString:@"idfv"]];
            [ud setObject:idfa forKey:[kDSPrefix stringByAppendingString:@"idfa"]];
            [ud setObject:hwMachine forKey:[kDSPrefix stringByAppendingString:@"hwMachine"]];
            [ud setObject:osVer forKey:[kDSPrefix stringByAppendingString:@"osVer"]];
            [ud setObject:devName forKey:[kDSPrefix stringByAppendingString:@"devName"]];
            [ud setObject:@(totalDisk) forKey:[kDSPrefix stringByAppendingString:@"totalDisk"]];
            [ud setObject:@(freeDisk) forKey:[kDSPrefix stringByAppendingString:@"freeDisk"]];
            [ud setDouble:uptimeOffset forKey:[kDSPrefix stringByAppendingString:@"uptimeOffset"]];
            [ud setInteger:bootTimeSec forKey:[kDSPrefix stringByAppendingString:@"bootTimeSec"]];
            [ud setFloat:battery forKey:[kDSPrefix stringByAppendingString:@"battery"]];
            [ud setInteger:batteryState forKey:[kDSPrefix stringByAppendingString:@"batteryState"]];
            [ud setObject:ua forKey:[kDSPrefix stringByAppendingString:@"ua"]];
            [ud synchronize];
        }

        cached = @{
            @"idfv": [ud stringForKey:[kDSPrefix stringByAppendingString:@"idfv"]],
            @"idfa": [ud stringForKey:[kDSPrefix stringByAppendingString:@"idfa"]],
            @"hwMachine": [ud stringForKey:[kDSPrefix stringByAppendingString:@"hwMachine"]],
            @"osVer": [ud stringForKey:[kDSPrefix stringByAppendingString:@"osVer"]],
            @"devName": [ud stringForKey:[kDSPrefix stringByAppendingString:@"devName"]],
            @"totalDisk": [ud objectForKey:[kDSPrefix stringByAppendingString:@"totalDisk"]],
            @"freeDisk": [ud objectForKey:[kDSPrefix stringByAppendingString:@"freeDisk"]],
            @"uptimeOffset": @([ud doubleForKey:[kDSPrefix stringByAppendingString:@"uptimeOffset"]]),
            @"bootTimeSec": @([ud integerForKey:[kDSPrefix stringByAppendingString:@"bootTimeSec"]]),
            @"battery": @([ud floatForKey:[kDSPrefix stringByAppendingString:@"battery"]]),
            @"batteryState": @([ud integerForKey:[kDSPrefix stringByAppendingString:@"batteryState"]]),
            @"ua": [ud stringForKey:[kDSPrefix stringByAppendingString:@"ua"]]
        };
    });
    return cached;
}

#pragma mark - C Level Hooks (fishhook)

static int my_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int ret = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (ret == 0 && name != NULL && oldlenp != NULL) {
        if (strcmp(name, "hw.machine") == 0 || strcmp(name, "hw.model") == 0) {
            const char *fakeMachine = [ds_profile()[@"hwMachine"] UTF8String];
            size_t len = strlen(fakeMachine) + 1;
            if (oldp != NULL && *oldlenp >= len) {
                memcpy(oldp, fakeMachine, len);
            }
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

static int my_uname(struct utsname *u) {
    int ret = orig_uname(u);
    if (ret == 0 && u != NULL) {
        const char *fakeMachine = [ds_profile()[@"hwMachine"] UTF8String];
        strncpy(u->machine, fakeMachine, sizeof(u->machine) - 1);
        u->machine[sizeof(u->machine) - 1] = '\0';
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
    if (!headers[@"User-Agent"]) {
        headers[@"User-Agent"] = ds_profile()[@"ua"];
    }
    cfg.HTTPAdditionalHeaders = headers;
    return cfg;
}
@end

#pragma mark - Constructor

__attribute__((constructor))
static void DeepSpoofBoot(void) {
    ds_profile();

    // 1. Rebind ฟังก์ชันระดับ C
    struct rebinding rebs[] = {
        {"sysctlbyname", (void *)my_sysctlbyname, (void **)&orig_sysctlbyname},
        {"uname", (void *)my_uname, (void **)&orig_uname}
    };
    rebind_symbols(rebs, 2);

    // 2. Swizzle เมธอดระดับ Objective-C
    ds_swizzle([UIDevice class], @selector(identifierForVendor), @selector(ds_identifierForVendor));
    ds_swizzle([UIDevice class], @selector(name), @selector(ds_name));
    ds_swizzle([UIDevice class], @selector(systemVersion), @selector(ds_systemVersion));
    ds_swizzle([UIDevice class], @selector(batteryLevel), @selector(ds_batteryLevel));
    ds_swizzle([UIDevice class], @selector(batteryState), @selector(ds_batteryState));

    ds_swizzle([ASIdentifierManager class], @selector(advertisingIdentifier), @selector(ds_advertisingIdentifier));
    ds_swizzle([NSProcessInfo class], @selector(systemUptime), @selector(ds_systemUptime));
    ds_swizzle([NSProcessInfo class], @selector(hostName), @selector(ds_hostName));
    ds_swizzle([NSFileManager class], @selector(attributesOfFileSystemForPath:error:), @selector(ds_attributesOfFileSystemForPath:error:));

    // Swizzle Class Method ของ NSURLSessionConfiguration
    Method m1 = class_getClassMethod([NSURLSessionConfiguration class], @selector(defaultSessionConfiguration));
    Method m2 = class_getClassMethod([NSURLSessionConfiguration class], @selector(ds_defaultSessionConfiguration));
    if (m1 && m2) method_exchangeImplementations(m1, m2);

    // 3. ล้าง Clipboard ตอนเปิดแอป (กัน SDK แอบฝาก Tracking Token ไว้ใน Pasteboard)
    dispatch_async(dispatch_get_main_queue(), ^{
        [UIPasteboard generalPasteboard].strings = @[];
    });
}
