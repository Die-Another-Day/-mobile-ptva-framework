require 'json'
require 'time'

module MPF
  module Reporting
    class ReportGenerator
      def self.generate_owasp_text_report(report)
        output = []
        output << "\nOWASP Mobile Top 10 Compliance Report"
        output << "====================================="
        output << "Generated: #{Time.now}"
        output << "Overall Score: #{report[:compliance_score]}/100"
        output << "Risk Level: #{report[:compliance_score] < 50 ? 'CRITICAL' : (report[:compliance_score] < 80 ? 'HIGH' : 'ACCEPTABLE')}"
        output << "\nSummary:"
        output << "  Critical Risks: #{report[:critical_risks]}"
        output << "  High Risks:     #{report[:high_risks]}"
        output << "  Medium Risks:   #{report[:medium_risks]}"
        output << "  Low Risks:      #{report[:low_risks]}"
        output << "  Categories Affected: #{report[:categories_affected]}/#{report[:total_categories]}"
        output << "\nDetailed Findings by Category:"
        output << "------------------------------"

        report[:details].each do |id, detail|
          next if detail[:risk] == "NONE"
          
          output << "\n[#{id}] #{detail[:name]}"
          output << "Risk: #{detail[:risk]}"
          output << "Findings:"
          
          detail[:findings].each do |f|
            output << "  - [#{f['severity'].upcase}] #{f['description']}"
            output << "    Component: #{f['component']}"
            output << "    Evidence: #{f['evidence']}" if f['evidence']
          end
        end
        
        output << "\n" + ("=" * 40) + "\n"
        
        # Return as string
        output.join("\n")
      end
      
      def self.save_report(content, format, path)
        File.write(path, content)
        path
      end
    end
  end
end
