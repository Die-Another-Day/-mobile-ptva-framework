require 'stringio'
require_relative '../lib/mpf/core/console'
require 'open3'
require 'fileutils'

# Helper to run a sequence of console commands and capture output
class RuntimeTester
  def initialize
    @console = MPF::Core::Console.new
    @logs = []
  end

  def capture(cmd)
    out = StringIO.new
    err = StringIO.new
    orig_stdout = $stdout
    orig_stderr = $stderr
    $stdout = out
    $stderr = err
    begin
      @console.send(:handle_command, cmd)
    rescue SystemExit
      # ignore exit
    rescue => e
      puts "[TEST ERROR] #{e.class}: #{e.message}"
      puts e.backtrace.first(5)
    ensure
      $stdout = orig_stdout
      $stderr = orig_stderr
    end
    text = out.string
    @logs << { command: cmd, output: text, error: err.string }
    puts "---> Command: #{cmd}\n#{text}\n"
    text
  end

  def write_logs(path)
    File.write(path, JSON.pretty_generate(@logs))
  end
end

# Monkeypatch Open3.capture3 to simulate apktool when invoked
orig_capture3 = Open3.method(:capture3)
Open3.define_singleton_method(:capture3) do |cmd|
  if cmd.to_s.include?('apktool d')
    # Extract -o "path"
    outdir = cmd.to_s[/-o\s+"([^"]+)"/,1]
    if outdir
      FileUtils.mkdir_p(outdir)
      # Create a minimal AndroidManifest.xml to trigger rules
      manifest = <<~XML
        <manifest package="jakhar.aseem.diva" xmlns:android="http://schemas.android.com/apk/res/android">
          <application android:allowBackup="true">
            <provider android:name="com.example.Provider" android:exported="true" android:authorities="jakhar.aseem.diva.provider"/>
            <activity android:name="MainActivity" android:exported="true">
              <intent-filter>
                <action android:name="android.intent.action.MAIN" />
              </intent-filter>
            </activity>
          </application>
        </manifest>
      XML
      File.write(File.join(outdir, 'AndroidManifest.xml'), manifest)
      FileUtils.mkdir_p(File.join(outdir, 'smali'))
      File.write(File.join(outdir, 'smali', 'Example.smali'), '// sample smali with getExternalStorageDirectory')
    end
    status = Object.new
    def status.success?; true; end
    return ['', '', status]
  else
    orig_capture3.call(cmd)
  end
end

# Create dummy APK file to satisfy existence checks
dummy_apk = 'dummy_test.apk'
File.write(dummy_apk, 'PK\x03\x04') unless File.exist?(dummy_apk)

tester = RuntimeTester.new

# Command discovery
tester.capture('help')
tester.capture('show all')
tester.capture('show exploits')
tester.capture('show payloads')
tester.capture('show auxiliary')

tester.capture('search provider')

# Test static analysis module
tester.capture('use auxiliary/static_analysis')
tester.capture('show options')
tester.capture("set APK #{dummy_apk}")
tester.capture('set OUTPUT_DIR reports/static')
tester.capture('set WORKSPACE workspace')
out = tester.capture('run')

# Test intel analysis module
tester.capture('use auxiliary/intel_analysis')
tester.capture('show options')
tester.capture("set APK #{dummy_apk}")
tester.capture('set OUTPUT_DIR reports/intel')
tester.capture('set WORKSPACE workspace')
out = tester.capture('run')

# Test dynamic analysis (should fail due to ADB missing)
tester.capture('use auxiliary/dynamic_analysis')
tester.capture('show options')
tester.capture("set APK #{dummy_apk}")
tester.capture('set PACKAGE jakhar.aseem.diva')
res = tester.capture('run')

# Summarize generated files
puts "\n=== Generated report files ==="
puts Dir.glob('reports/**/*.json').join("\n")
puts "\n=== Generated HTML files ==="
puts Dir.glob('reports/html/**/*.html').join("\n")

# Save logs
File.write('scripts/runtime_test_logs.json', JSON.pretty_generate(tester.instance_variable_get(:@logs)))

puts "\nRuntime test complete. Logs saved to scripts/runtime_test_logs.json"
