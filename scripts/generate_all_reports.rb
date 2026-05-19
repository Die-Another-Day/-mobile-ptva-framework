require 'json'
require_relative '../lib/mpf/reporting/report_manager'

files = Dir.glob('reports/static/static_analysis_*.json') + Dir.glob('reports/intel/intel_analysis_*.json')
if files.empty?
  puts "No analysis JSON files found."
  exit
end

files.each do |f|
  type = f.include?(File.join('reports','intel')) ? 'intel' : 'static'
  report = JSON.parse(File.read(f)) rescue {}
  package = report['package'] || report.dig('evidence','package') || 'unknown'
  res = MPF::Reporting::ReportManager.generate_reports(f, type, package)
  if res[:success]
    puts "#{f} -> OK: #{res[:html_path]}"
  else
    puts "#{f} -> FAIL: #{res[:error]}"
  end
end
