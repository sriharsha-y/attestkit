require 'json'

package = JSON.parse(File.read(File.join(__dir__, 'package.json')))

Pod::Spec.new do |s|
  s.name         = 'AttestKitReactNative'
  s.version      = package['version']
  s.summary      = package['description']
  s.homepage     = package['homepage']
  s.license      = package['license']
  s.author       = { 'Harsha Yarabarla' => 'harsha.yarabarla@gmail.com' }
  s.platforms    = { :ios => min_ios_version_supported }
  s.source       = { :git => 'https://github.com/sriharsha-y/attestkit.git', :tag => "v#{s.version}" }
  # Includes the AttestKit Swift core, copied in by scripts/sync-ios-core.mjs.
  s.source_files = 'ios/**/*.{h,m,mm,swift}'
  s.swift_version = '5.9'
  s.frameworks   = 'DeviceCheck', 'CryptoKit', 'LocalAuthentication', 'Security'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }

  install_modules_dependencies(s)
end
