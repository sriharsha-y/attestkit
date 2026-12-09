Pod::Spec.new do |s|
  s.name         = 'AttestKit'
  s.version      = '0.1.0'
  s.summary      = 'Apple App Attest for iOS: attested Secure Enclave keys and request assertions.'
  s.description  = 'AttestKit for iOS wraps Apple App Attest (DeviceCheck) and optional Face ID / Touch ID protected Secure Enclave keys, with a binding convention shared by the AttestKit server verifiers.'
  s.homepage     = 'https://github.com/sriharsha-y/attestkit'
  s.license      = { :type => 'Apache-2.0', :file => 'LICENSE' }
  s.author       = { 'Harsha Yarabarla' => 'harsha.yarabarla@gmail.com' }
  s.source       = { :git => 'https://github.com/sriharsha-y/attestkit.git', :tag => "v#{s.version}" }
  s.platform     = :ios, '15.0'
  s.swift_version = '5.9'
  s.source_files = 'packages/ios/Sources/AttestKit/**/*.swift'
  s.frameworks   = 'DeviceCheck', 'CryptoKit', 'LocalAuthentication', 'Security'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
end
