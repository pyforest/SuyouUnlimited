// SuyouUnlimited.m — 速游VPN / BeesVPN 3.6.3 无限流量
// Bundle: com.surfshell.proxy
// 注入：TrollFools，只注主 App（VPN 扩展 TunnelExtension 内无任何额度逻辑）
//
// 三条链路，优先级从高到低：
//   C 身份层（核心）：改写 loginByDeviceId 请求体的 device_id
//                    → 服务端视为新设备 → 每次发 512MB 新额度
//                    → 不依赖 Keychain 权限，TrollFools 注入下也能用
//   A 网络层：改写响应 JSON transfer_enable→512TB, u/d→0, banned→0
//   B 模型层：setTransferEnable 强制大值、remainingTraffic 大值、dataExhaustion 恒 NO
//
// 编译见 build.yml（GitHub Actions 自动出 dylib）

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <Security/Security.h>

#define LOG(fmt, ...) NSLog(@"[SuyouUnlimited] " fmt, ##__VA_ARGS__)

static const long long kFakeEnable    = 512LL * 1024 * 1024 * 1024 * 1024; // 512 TB
static const long long kFakeRemaining = 511LL * 1024 * 1024 * 1024 * 1024;

// 每次登录都换新设备身份
static BOOL gRotateDeviceId = YES;

#pragma mark - 工具

static NSString *randomUUID(void) {
    return [[NSUUID UUID] UUIDString];
}

// 从 NSInputStream 读出全部数据
static NSData *drainStream(NSInputStream *stream) {
    if (!stream) return nil;
    [stream open];
    NSMutableData *buf = [NSMutableData data];
    uint8_t chunk[4096];
    while ([stream hasBytesAvailable]) {
        NSInteger n = [stream read:chunk maxLength:sizeof(chunk)];
        if (n <= 0) break;
        [buf appendBytes:chunk length:(NSUInteger)n];
    }
    [stream close];
    return buf.length ? buf : nil;
}

#pragma mark - 请求体改写：换 device_id

// 返回改写后的 request（若无需改写则原样返回）
static NSURLRequest *rewriteRequest(NSURLRequest *req) {
    if (!gRotateDeviceId) return req;

    NSString *url = req.URL.absoluteString ?: @"";
    BOOL isLogin = [url containsString:@"loginByDeviceId"];
    if (!isLogin) return req;

    NSData *body = req.HTTPBody;
    if (!body && req.HTTPBodyStream) {
        body = drainStream(req.HTTPBodyStream);
    }
    if (!body) {
        LOG(@"loginByDeviceId 但读不到 body");
        return req;
    }

    NSMutableDictionary *d =
        [NSJSONSerialization JSONObjectWithData:body
                                        options:NSJSONReadingMutableContainers
                                          error:NULL];
    if (![d isKindOfClass:[NSMutableDictionary class]] || !d[@"device_id"]) {
        LOG(@"body 结构异常: %@", [[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding]);
        return req;
    }

    NSString *old = d[@"device_id"];
    NSString *fresh = randomUUID();
    d[@"device_id"] = fresh;

    NSData *newBody = [NSJSONSerialization dataWithJSONObject:d options:0 error:NULL];
    if (!newBody) return req;

    NSMutableURLRequest *m = [req mutableCopy];
    m.HTTPBody = newBody;
    [m setValue:[NSString stringWithFormat:@"%lu", (unsigned long)newBody.length]
        forHTTPHeaderField:@"Content-Length"];

    LOG(@"device_id %@ -> %@", old, fresh);
    return m;
}

#pragma mark - 响应体改写：放大额度

static NSData *rewriteResponse(NSData *data) {
    if (data.length < 2) return data;

    NSMutableDictionary *root =
        [NSJSONSerialization JSONObjectWithData:data
                                        options:NSJSONReadingMutableContainers
                                          error:NULL];
    if (!root) return data;

    __block BOOL changed = NO;
    __block void (^deep)(id);
    void (^recurse)(id);
    __block void (^deepRef)(id);
    deep = ^(id n) {
        if ([n isKindOfClass:[NSMutableDictionary class]]) {
            NSMutableDictionary *d = n;
            for (NSString *k in [[d allKeys] copy]) {
                id v = d[k];
                BOOL isNum = [v isKindOfClass:[NSNumber class]];
                if ([k isEqualToString:@"transfer_enable"] && isNum) {
                    d[k] = @(kFakeEnable); changed = YES;
                } else if (([k isEqualToString:@"u"] || [k isEqualToString:@"d"]) && isNum) {
                    d[k] = @(0); changed = YES;
                } else if ([k isEqualToString:@"banned"] && isNum) {
                    d[k] = @(0); changed = YES;
                } else {
                    if (deepRef) deepRef(v);
                }
            }
        } else if ([n isKindOfClass:[NSMutableArray class]]) {
            for (id e in (NSMutableArray *)n) {
                if (deepRef) deepRef(e);
            }
        }
    };
    deepRef = deep;
    recurse = deepRef;
    (void)recurse;
    deep(root);

    if (!changed) return data;
    NSData *out = [NSJSONSerialization dataWithJSONObject:root options:0 error:NULL];
    if (out) LOG(@"响应已放大额度");
    return out ?: data;
}

#pragma mark - A 网络层

static void hookURLSession(void) {
    Class cls = NSClassFromString(@"NSURLSession");
    if (!cls) return;

    SEL s1 = NSSelectorFromString(@"dataTaskWithRequest:completionHandler:");
    Method m1 = class_getInstanceMethod(cls, s1);
    if (m1) {
        IMP orig = method_getImplementation(m1);
        method_setImplementation(m1, imp_implementationWithBlock(
            ^id(id _self, NSURLRequest *req, void (^h)(NSData *, NSURLResponse *, NSError *)) {
                NSURLRequest *r2 = rewriteRequest(req);
                void (^wrap)(NSData *, NSURLResponse *, NSError *) =
                ^(NSData *d, NSURLResponse *r, NSError *e) {
                    if (h) h(rewriteResponse(d), r, e);
                };
                return ((id(*)(id, SEL, NSURLRequest *, id))orig)(_self, s1, r2, wrap);
            }));
        LOG(@"hook dataTaskWithRequest:completionHandler:");
    }

    SEL s2 = NSSelectorFromString(@"dataTaskWithURL:completionHandler:");
    Method m2 = class_getInstanceMethod(cls, s2);
    if (m2) {
        IMP orig = method_getImplementation(m2);
        method_setImplementation(m2, imp_implementationWithBlock(
            ^id(id _self, NSURL *url, void (^h)(NSData *, NSURLResponse *, NSError *)) {
                void (^wrap)(NSData *, NSURLResponse *, NSError *) =
                ^(NSData *d, NSURLResponse *r, NSError *e) {
                    if (h) h(rewriteResponse(d), r, e);
                };
                return ((id(*)(id, SEL, NSURL *, id))orig)(_self, s2, url, wrap);
            }));
        LOG(@"hook dataTaskWithURL:completionHandler:");
    }
}

#pragma mark - B 模型层（Swift 属性若导出到 ObjC 则生效，否则静默跳过）

static void hookModels(void) {
    unsigned int n = 0;
    Class *classes = objc_copyClassList(&n);
    for (unsigned int i = 0; i < n; i++) {
        NSString *cn = NSStringFromClass(classes[i]);
        if (![cn hasPrefix:@"BeesVPN."]) continue;

        for (NSString *s in @[@"setTransferEnable:", @"setTransfer_enable:"]) {
            SEL sel = NSSelectorFromString(s);
            Method m = class_getInstanceMethod(classes[i], sel);
            if (!m) continue;
            IMP orig = method_getImplementation(m);
            method_setImplementation(m, imp_implementationWithBlock(^(id _self, long long v) {
                ((void(*)(id, SEL, long long))orig)(_self, sel, kFakeEnable);
            }));
            LOG(@"hook -[%@ %@]", cn, s);
        }

        {
            SEL sel = NSSelectorFromString(@"remainingTraffic");
            Method m = class_getInstanceMethod(classes[i], sel);
            if (m) {
                method_setImplementation(m, imp_implementationWithBlock(^long long(id _self) {
                    return kFakeRemaining;
                }));
                LOG(@"hook -[%@ remainingTraffic]", cn);
            }
        }

        for (NSString *s in @[@"dataExhaustion", @"isDataExhaustion",
                              @"showDataExhaustion", @"isShowDataExhaustion"]) {
            SEL sel = NSSelectorFromString(s);
            Method m = class_getInstanceMethod(classes[i], sel);
            if (!m) continue;
            method_setImplementation(m, imp_implementationWithBlock(^BOOL(id _self) {
                return NO;
            }));
            LOG(@"hook -[%@ %@] -> NO", cn, s);
        }
    }
    if (classes) free(classes);
}

#pragma mark - 启动

__attribute__((constructor))
static void SuyouUnlimitedInit(void) {
    LOG(@"loaded in %@", [[NSBundle mainBundle] bundleIdentifier]);
    hookURLSession();
    hookModels();
    LOG(@"init done");
}
