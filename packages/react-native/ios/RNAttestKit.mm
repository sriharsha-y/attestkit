// The class is declared here, not in a public header: this pod also compiles Swift, and a public
// header that imports the C++ codegen spec breaks the pod's Clang module for Swift.
#import <RNAttestKitSpec/RNAttestKitSpec.h>

NS_ASSUME_NONNULL_BEGIN
@interface RNAttestKit : NSObject <NativeAttestKitSpec>
@end
NS_ASSUME_NONNULL_END

// Swift core compiled into this pod (see scripts/sync-ios-core.mjs).
#if __has_include(<AttestKitReactNative/AttestKitReactNative-Swift.h>)
#import <AttestKitReactNative/AttestKitReactNative-Swift.h>
#else
#import "AttestKitReactNative-Swift.h"
#endif

static NSData *_Nullable ATKDecodeBase64URL(NSString *s)
{
  NSMutableString *b64 = [[s stringByReplacingOccurrencesOfString:@"-" withString:@"+"] mutableCopy];
  [b64 replaceOccurrencesOfString:@"_" withString:@"/" options:0 range:NSMakeRange(0, b64.length)];
  while (b64.length % 4 != 0) [b64 appendString:@"="];
  return [[NSData alloc] initWithBase64EncodedString:b64 options:0];
}

static void ATKReject(RCTPromiseRejectBlock reject, NSError *_Nullable error)
{
  NSString *code = error.userInfo[@"code"] ?: @"FAILED";
  reject(code, error.localizedDescription ?: @"AttestKit error", error);
}

@implementation RNAttestKit

RCT_EXPORT_MODULE(AttestKit)

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:(const facebook::react::ObjCTurboModule::InitParams &)params
{
  return std::make_shared<facebook::react::NativeAttestKitSpecJSI>(params);
}

#pragma mark - Android-only

- (void)unsupported:(RCTPromiseRejectBlock)reject
{
  reject(@"UNSUPPORTED_PLATFORM", @"This method is only available on Android", nil);
}

- (void)preparePlayIntegrity:(NSString *)cloudProjectNumber resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject { [self unsupported:reject]; }
- (void)requestPlayIntegrityToken:(NSString *)body challenge:(NSString *)challenge resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject { [self unsupported:reject]; }
- (void)generateAttestedKey:(NSString *)alias challenge:(NSString *)challenge preferStrongBox:(BOOL)preferStrongBox userAuthTimeoutSeconds:(double)userAuthTimeoutSeconds allowDeviceCredential:(BOOL)allowDeviceCredential resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject { [self unsupported:reject]; }
- (void)signRequest:(NSString *)alias body:(NSString *)body challenge:(NSString *)challenge resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject { [self unsupported:reject]; }
- (void)signRequestWithPrompt:(NSString *)alias body:(NSString *)body challenge:(NSString *)challenge title:(NSString *)title subtitle:(NSString *)subtitle cancelText:(NSString *)cancelText allowDeviceCredential:(BOOL)allowDeviceCredential resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject { [self unsupported:reject]; }
- (void)deleteKey:(NSString *)alias resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject { [self unsupported:reject]; }

#pragma mark - App Attest

- (void)isAppAttestSupported:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  resolve(@([ATKAttestKit isAppAttestSupported]));
}

- (void)appAttestGenerateKey:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [ATKAttestKit generateKeyWithCompletion:^(NSString *_Nullable keyId, NSError *_Nullable error) {
    if (keyId) resolve(keyId); else ATKReject(reject, error);
  }];
}

- (void)appAttestAttestKey:(NSString *)keyId challenge:(NSString *)challenge resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  NSData *c = ATKDecodeBase64URL(challenge);
  if (!c) { reject(@"INVALID_INPUT", @"challenge is not base64url", nil); return; }
  [ATKAttestKit attestKey:keyId challenge:c completion:^(NSData *_Nullable attestation, NSError *_Nullable error) {
    if (attestation) resolve([attestation base64EncodedStringWithOptions:0]); else ATKReject(reject, error);
  }];
}

- (void)appAttestGenerateAssertion:(NSString *)keyId body:(NSString *)body challenge:(NSString *)challenge resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  NSData *c = ATKDecodeBase64URL(challenge);
  if (!c) { reject(@"INVALID_INPUT", @"challenge is not base64url", nil); return; }
  [ATKAttestKit generateAssertion:keyId body:body challenge:c completion:^(NSData *_Nullable assertion, NSError *_Nullable error) {
    if (assertion) resolve([assertion base64EncodedStringWithOptions:0]); else ATKReject(reject, error);
  }];
}

#pragma mark - User-auth key

- (void)createUserAuthKey:(NSString *)tag policy:(NSString *)policy resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  NSError *error = nil;
  NSData *publicKey = [ATKAttestKit createUserAuthKey:tag policy:policy error:&error];
  if (publicKey) resolve([publicKey base64EncodedStringWithOptions:0]); else ATKReject(reject, error);
}

- (void)signRequestWithUserAuthKey:(NSString *)tag body:(NSString *)body challenge:(NSString *)challenge reason:(NSString *)reason resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  NSData *c = ATKDecodeBase64URL(challenge);
  if (!c) { reject(@"INVALID_INPUT", @"challenge is not base64url", nil); return; }
  [ATKAttestKit signRequestWithUserAuthKey:tag body:body challenge:c reason:reason completion:^(NSData *_Nullable signature, NSError *_Nullable error) {
    if (signature) resolve([signature base64EncodedStringWithOptions:0]); else ATKReject(reject, error);
  }];
}

- (void)deleteUserAuthKey:(NSString *)tag resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  [ATKAttestKit deleteUserAuthKey:tag];
  resolve(nil);
}

@end
