require 'json'
require 'fileutils'
require_relative 'html_reporter'

module MPF
  module Reporting
    class ReportManager
      def self.generate_reports(json_path, type = 'analysis', app_name = nil)
        # Validate input
        return { success: false, error: 'JSON file not found' } unless File.exist?(json_path)
        
        begin
          # Read JSON report
          json_content = File.read(json_path)
          report = JSON.parse(json_content)
          
          # Extract package name safely
          package = app_name || report['package'] || report['evidence']&.dig('package') || 'unknown'
          
          # Create standardized directory structure
          html_base_dir = File.join('reports', 'html', type, package)
          FileUtils.mkdir_p(html_base_dir)
          
          # Generate HTML using existing reporter
          html_reporter_path = HTMLReporter.generate(json_path, 'reports', package, type)
          
          unless html_reporter_path && File.exist?(html_reporter_path)
            return { success: false, error: 'HTML generation failed' }
          end
          
          # Single clean success print
          print_good("[+] HTML report generated: #{html_reporter_path}")
          
          # Return success with paths
          {
            success: true,
            json_path: json_path,
            html_path: html_reporter_path,
            package: package,
            type: type,
            html_url: File.join(html_base_dir, 'report.html')
          }
          
        rescue JSON::ParserError => e
          print_error("[-] Invalid JSON in #{json_path}: #{e.message}")
          { success: false, error: 'Invalid JSON format' }
        rescue => e
          print_error("[-] Report generation failed: #{e.message}")
          { success: false, error: e.message }
        end
      end

      private

      def self.print_good(msg)
        puts "[+] #{msg}"
      end

      def self.print_error(msg)
        puts "[-] #{msg}"
      end
    end
  end
end

