require 'json'

package = JSON.parse(File.read(File.join(__dir__, '..', 'package.json')))

Pod::Spec.new do |s|
  s.name           = 'RakomiDpop'
  s.version        = package['version']
  s.summary        = 'Platform keystore DPoP signing for the Rakomi React Native SDK.'
  s.description    = 'Creates and uses the DPoP key of the Rakomi React Native SDK in the iOS Keychain and Secure Enclave.'
  s.license        = package['license']
  s.author         = 'Rakomi'
  s.homepage       = 'https://rakomi.com'
  s.platforms      = { :ios => '15.1' }
  s.swift_version  = '5.9'
  s.source         = { :path => '.' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  s.source_files = '*.swift'
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_COMPILATION_MODE' => 'wholemodule'
  }
end
