require_relative 'm1_secrets'
require_relative 'm3_exported_components'
require_relative 'm4_input_validation'
require_relative 'm5_network_security'
require_relative 'm6_privacy'
require_relative 'm7_binary_protection'
require_relative 'm9_insecure_storage'
require_relative 'm10_cryptography'

module MPF
  module Analysis
    module Rules
      class RuleRegistry
        def initialize
          @rules = []
          load_defaults
        end

        def register(rule)
          @rules << rule
        end

        def get_rules_by_category(category)
          @rules.select { |r| r.owasp_category == category }
        end

        def all_rules
          @rules
        end

        def load_defaults
          register(M1SecretsRule.new)
          register(M3ExportedComponentsRule.new)
          register(M4InputValidationRule.new)
          register(M5NetworkSecurityRule.new)
          register(M6PrivacyRule.new)
          register(M7BinaryProtectionRule.new)
          register(M9InsecureStorageRule.new)
          register(M10CryptographyRule.new)
        end
      end
    end
  end
end
