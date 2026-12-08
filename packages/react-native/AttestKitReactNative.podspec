require 'json'

package = JSON.parse(File.read(File.join(__dir__, 'package.json')))

Pod::Spec.new do |s|
  s.name         = 'AttestKitReactNative'
  s.version      = package['version']
  s.summary      = package['description']
  s.homepage     = package['homepage']
  s.license      = package['license']
  s.author       = { 'Harsha Yarabarla' => 'harsha.yarabarla@gmail.com' }
  s.platforms    = { :ios => '14.0' }
  s.source       = { :git => 'https://github.com/sriharsha-y/attestkit.git', :tag => "v#{s.version}" }
  s.source_files = 'ios/**/*.{h,m,mm}'

  s.dependency 'AttestKit', package['version']

  install_modules_dependencies(s)
end
