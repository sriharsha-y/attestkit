Pod::Spec.new do |s|
  s.name             = 'attestkit_flutter'
  s.version          = '0.1.0'
  s.summary          = 'App attestation for Flutter on iOS (Apple App Attest).'
  s.description      = 'Flutter plugin wrapping the AttestKit iOS SDK: App Attest and optional user-auth Secure Enclave keys.'
  s.homepage         = 'https://github.com/sriharsha-y/attestkit'
  s.license          = { :type => 'Apache-2.0' }
  s.author           = { 'Harsha Yarabarla' => 'harsha.yarabarla@gmail.com' }
  s.source           = { :path => '.' }
  s.source_files     = 'Classes/**/*'
  s.dependency 'Flutter'
  s.dependency 'AttestKit', '0.1.0'
  s.platform         = :ios, '14.0'
  s.swift_version    = '5.9'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
end
