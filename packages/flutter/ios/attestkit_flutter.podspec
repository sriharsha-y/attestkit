Pod::Spec.new do |s|
  s.name             = 'attestkit_flutter'
  s.version          = '0.1.1'
  s.summary          = 'App attestation for Flutter on iOS (Apple App Attest).'
  s.description      = 'Flutter plugin wrapping the AttestKit iOS SDK: App Attest and optional user-auth Secure Enclave keys.'
  s.homepage         = 'https://github.com/sriharsha-y/attestkit'
  s.license          = { :type => 'Apache-2.0', :file => '../LICENSE' }
  s.author           = { 'Harsha Yarabarla' => 'harsha.yarabarla@gmail.com' }
  s.source           = { :path => '.' }
  # Includes the AttestKit Swift core, copied in by scripts/sync-ios-core.mjs.
  s.source_files     = 'attestkit_flutter/Sources/attestkit_flutter/**/*.swift'
  s.dependency 'Flutter'
  s.frameworks       = 'DeviceCheck', 'CryptoKit', 'LocalAuthentication', 'Security'
  s.platform         = :ios, '15.0'
  s.swift_version    = '5.9'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
end
