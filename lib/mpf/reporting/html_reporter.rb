require 'json'
require 'fileutils'
require 'time'

module MPF
  module Reporting
    class HTMLReporter
      def self.generate(json_path, output_dir, app_name, type = nil)
        return unless File.exist?(json_path)

        # Create output directory
        html_dir = if type && !type.to_s.empty?
                     File.join(output_dir, 'html', type, app_name)
                   else
                     File.join(output_dir, 'html', app_name)
                   end
        FileUtils.mkdir_p(html_dir)

        # Read JSON report
        report = JSON.parse(File.read(json_path))

        # Generate HTML
        html_content = generate_html(report, app_name, File.basename(json_path))

        # Save HTML report
        report_html = File.join(html_dir, 'report.html')
        File.write(report_html, html_content)

        # Return path for logging
        report_html
      end

      def self.generate_html(report, app_name, json_filename)
        # Be defensive: fixture/report JSON may not contain expected keys for HTML dashboard.
        scan_time = begin
          ts = report['timestamp']
          ts ? Time.parse(ts).strftime('%Y-%m-%d %H:%M:%S') : 'unknown'
        rescue StandardError
          'unknown'
        end
        
        # Severity colors (keep both a Ruby hash for template usage
        # and a JSON string for in-page JavaScript)
        severity_colors_hash = {
          'critical' => '#dc3545',
          'high' => '#fd7e14',
          'medium' => '#ffc107',
          'low' => '#0dcaf0',
          'none' => '#6c757d'
        }
        severity_colors = severity_colors_hash.to_json

        findings = report['findings'] || []
        fs = report['findings_summary'] || {}
        cvss = report['cvss_analysis'] || {}
        attack_graph = report['attack_graph'] || {}
        payloads = report['payload_recommendations'] || {}
        owasp = report['owasp_compliance'] || { compliance_score: 0 }
        risk = report['risk_summary'] || {}

        <<~HTML
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>#{app_name} - MPF Intelligence Report</title>
  <style>
    :root {
      --bg-primary: #0a0a0a;
      --bg-secondary: #1a1a1a;
      --bg-card: #222222;
      --text-primary: #ffffff;
      --text-secondary: #cccccc;
      --accent: #00ff88;
      --border: #333333;
      --shadow: 0 4px 20px rgba(0,0,0,0.5);
    }

    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { 
      font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; 
      background: var(--bg-primary); 
      color: var(--text-primary); 
      line-height: 1.6;
      padding: 20px;
    }
    .container { max-width: 1400px; margin: 0 auto; }
    
    /* Header */
    .header { 
      text-align: center; 
      background: linear-gradient(135deg, var(--bg-secondary), var(--bg-card)); 
      padding: 30px; 
      border-radius: 15px; 
      margin-bottom: 30px; 
      box-shadow: var(--shadow);
    }
    .header h1 { 
      font-size: 2.5em; 
      background: linear-gradient(45deg, var(--accent), #00cc6a); 
      -webkit-background-clip: text; 
      -webkit-text-fill-color: transparent; 
      margin-bottom: 10px;
    }
    .risk-score { 
      font-size: 4em; 
      font-weight: bold; 
      margin: 20px 0; 
    }
    
    /* Cards */
    .cards-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 20px; margin: 30px 0; }
    .card { 
      background: var(--bg-card); 
      padding: 25px; 
      border-radius: 12px; 
      text-align: center; 
      box-shadow: var(--shadow); 
      transition: transform 0.3s; 
    }
    .card:hover { transform: translateY(-5px); }
    .card-value { font-size: 2.5em; font-weight: bold; }
    .card-label { color: var(--text-secondary); font-size: 0.95em; }
    
    /* Chart */
    .chart-container { 
      background: var(--bg-card); 
      padding: 30px; 
      border-radius: 12px; 
      margin: 30px 0; 
      box-shadow: var(--shadow); 
      text-align: center; 
    }
    canvas { max-width: 100%; height: 300px; }
    
    /* Sections */
    .section { 
      background: var(--bg-card); 
      margin: 30px 0; 
      border-radius: 12px; 
      overflow: hidden; 
      box-shadow: var(--shadow); 
    }
    .section-header { 
      background: var(--bg-secondary); 
      padding: 20px 30px; 
      cursor: pointer; 
      font-size: 1.3em; 
      font-weight: bold; 
      display: flex; 
      justify-content: space-between; 
      align-items: center; 
    }
    .section-content { padding: 30px; display: none; }
    .section.active .section-content { display: block; }
    
    /* Table */
    table { width: 100%; border-collapse: collapse; margin: 20px 0; }
    th, td { padding: 12px; text-align: left; border-bottom: 1px solid var(--border); }
    th { background: var(--bg-secondary); font-weight: bold; }
    tr:hover { background: rgba(255,255,255,0.05); }
    .severity-badge { 
      padding: 6px 12px; 
      border-radius: 20px; 
      font-size: 0.85em; 
      font-weight: bold; 
      color: white; 
    }
    
    /* Attack chains */
    .attack-chain { 
      background: rgba(0,255,136,0.1); 
      padding: 20px; 
      margin: 15px 0; 
      border-left: 5px solid var(--accent); 
      border-radius: 5px; 
    }
    
    /* Responsive */
    @media (max-width: 768px) { 
      .container { padding: 10px; } 
      .header h1 { font-size: 2em; }
      .risk-score { font-size: 2.5em; }
      .cards-grid { grid-template-columns: repeat(2, 1fr); }
    }
  </style>
</head>
<body>
  <div class="container">
    <!-- Header -->
      <div class="header">
      <h1>#{app_name}</h1>
      <div>Package: #{report['package']}</div>
      <div>Scan Time: #{scan_time}</div>
      <div class="risk-score" id="riskScore" style="color: #{severity_colors_hash[risk['overall_severity']] || '#6c757d'}">
        #{risk['overall_risk'] || 0}/10
      </div>
    </div>

    <!-- Summary Cards -->
    <div class="cards-grid">
      <div class="card">
        <div class="card-value" style="color: var(--accent);">#{fs['total'] || 0}</div>
        <div class="card-label">Total Findings</div>
      </div>
      <div class="card">
        <div class="card-value" style="color: #dc3545;">#{fs['critical'] || 0}</div>
        <div class="card-label">Critical</div>
      </div>
      <div class="card">
        <div class="card-value" style="color: #fd7e14;">#{fs['high'] || 0}</div>
        <div class="card-label">High</div>
      </div>
      <div class="card">
        <div class="card-value" style="color: #ffc107;">#{fs['medium'] || 0}</div>
        <div class="card-label">Medium</div>
      </div>
      <div class="card">
        <div class="card-value" style="color: #0dcaf0;">#{fs['low'] || 0}</div>
        <div class="card-label">Low</div>
      </div>
      <div class="card">
        <div class="card-value" style="color: #{(owasp['compliance_score'] || 0) < 50 ? '#dc3545' : (owasp['compliance_score'] || 0) < 80 ? '#fd7e14' : 'var(--accent)'};">#{owasp['compliance_score'] || 0}%</div>
        <div class="card-label">OWASP Compliance</div>
      </div>
      <div class="card">
        <div class="card-value" style="color: var(--accent);">#{risk['exploitation_probability'] || 0}%</div>
        <div class="card-label">Exploit Probability</div>
      </div>
    </div>

    <!-- Severity Chart -->
    <div class="chart-container">
      <h3>Severity Distribution</h3>
      <canvas id="severityChart"></canvas>
    </div>

    <!-- Attack Chains -->
    <div class="section">
      <div class="section-header" onclick="toggleSection(this)">
        Attack Chain Visualization
        <span>▼</span>
      </div>
      <div class="section-content">
        #{if attack_graph['active_paths'] && !attack_graph['active_paths'].empty?
          attack_graph['active_paths'].map { |path|
            "<div class='attack-chain'>
              <strong>#{path['name'] || path[:name]}</strong> (Risk: #{path['risk_score'] || path[:risk_score]} )
              <br>#{path['description'] || path[:description] || 'Exported Provider → SQL Injection → Data Exfiltration'}
            </div>"
          }.join
        else
          '<p>No attack chains identified.</p>'
        end}
      </div>
    </div>

    <!-- Findings Table -->
    <div class="section">
      <div class="section-header" onclick="toggleSection(this)">
        Findings Table (#{findings.length} total)
        <span>▼</span>
      </div>
      <div class="section-content">
        <table id="findingsTable">
          <thead>
            <tr>
              <th>ID</th>
              <th>Severity</th>
              <th>Description</th>
              <th>OWASP</th>
              <th>CVSS</th>
            </tr>
          </thead>
          <tbody>
            #{findings.map { |f|
              sev = f['cvss_severity'] || f[:cvss_severity] || 'unknown'
              sev_color = severity_colors_hash[sev.downcase] || '#6c757d'
              "<tr>
                <td>#{f['id']}</td>
                <td><span class='severity-badge' style='background: #{sev_color}'>#{sev.upcase}</span></td>
                <td>#{f['description'] || f[:description] || 'N/A'}</td>
                <td>#{f['owasp_category'] || 'N/A'}</td>
                <td>#{f['cvss_score'] || f[:cvss_score] || 'N/A'}</td>
              </tr>"
            }.join}
          </tbody>
        </table>
      </div>
    </div>

    <!-- Payload Recommendations -->
    <div class="section">
      <div class="section-header" onclick="toggleSection(this)">
        Payload Recommendations (#{payloads['total'] || 0})
        <span>▼</span>
      </div>
      <div class="section-content">
        #{if payloads['recommendations']
          payloads['recommendations'].first(10).map { |r|
            "<div style='padding: 15px; background: rgba(0,255,136,0.1); margin: 10px 0; border-radius: 8px;'>
              <strong>#{r['payload'] || r[:payload]}</strong> 
              <span style='float: right; color: var(--accent);'>#{r['confidence'] || r[:confidence]}%</span>
              <br><small>#{r['reason'] || r[:reason]}</small>
            </div>"
}.join
        else
          '<p>No recommendations available.</p>'
        end}
      </div>
    </div>

    <!-- Explainability -->
    <div class="section">
      <div class="section-header" onclick="toggleSection(this)">
        Explainability Engine
        <span>▼</span>
      </div>
      <div class="section-content">
        #{findings.first(5).map { |f|
          exp = f['explanation']
          if exp
            "<div style='margin-bottom: 25px;'>
              <h4>#{f['id']} - Why This Matters</h4>
              <p><strong>Impact:</strong> #{exp['why_matters']}</p>
              <p><strong>Attacker Can:</strong> #{Array(exp['attacker_can']).join(', ')}</p>
              <p><strong>Real World:</strong> #{exp['real_world_impact']}</p>
              <p><strong>Urgency:</strong> #{exp['urgency']}</p>
            </div>"
          else
            ''
          end
        }.join}
      </div>
    </div>

    <!-- Raw JSON -->
    <div class="section">
      <div class="section-header" onclick="toggleSection(this)">
        Technical Details (Raw JSON)
        <span>▼</span>
      </div>
      <div class="section-content">
        <pre id="rawJson">#{JSON.pretty_generate(report)}</pre>
      </div>
    </div>
  </div>

  <script>
    // Severity colors
    const severityColors = #{severity_colors};

    // Toggle sections
    function toggleSection(header) {
      const section = header.parentElement;
      section.classList.toggle('active');
      const arrow = header.querySelector('span');
      arrow.textContent = section.classList.contains('active') ? '▲' : '▼';
    }

    // Donut chart (pure canvas)
    function drawDonutChart() {
      const canvas = document.getElementById('severityChart');
      const ctx = canvas.getContext('2d');
      canvas.width = 400;
      canvas.height = 300;

      const data = {
        critical: #{cvss['distribution']&.[]('critical') || 0},
        high: #{cvss['distribution']&.[]('high') || 0},
        medium: #{cvss['distribution']&.[]('medium') || 0},
        low: #{cvss['distribution']&.[]('low') || 0}
      };

      const colors = [severityColors.critical, severityColors.high, severityColors.medium, severityColors.low];
      const total = Object.values(data).reduce((a,b)=>a+b, 0);
      let startAngle = -Math.PI / 2;

      // Draw segments
      Object.entries(data).forEach(([label, value], i) => {
        if (value === 0) return;
        const sliceAngle = (value / total) * 2 * Math.PI;
        ctx.beginPath();
        ctx.arc(200, 150, 120, startAngle, startAngle + sliceAngle);
        ctx.lineTo(200, 150);
        ctx.fillStyle = colors[i];
        ctx.fill();
        ctx.strokeStyle = '#333';
        ctx.lineWidth = 2;
        ctx.stroke();
        startAngle += sliceAngle;
      });

      // Center circle
      ctx.beginPath();
      ctx.arc(200, 150, 60, 0, 2 * Math.PI);
      ctx.fillStyle = var(--bg-card);
      ctx.fill();

      // Center text
      ctx.fillStyle = var(--text-primary);
      ctx.font = 'bold 24px Segoe UI';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(total.toString(), 200, 155);
      ctx.font = '16px Segoe UI';
      ctx.fillText('Findings', 200, 175);

      // Legend
      const legendY = 240;
      Object.entries(data).forEach(([label, value], i) => {
        ctx.fillStyle = colors[i];
        ctx.fillRect(50, legendY - 10 + i*25, 20, 15);
        ctx.fillStyle = var(--text-primary);
        ctx.font = '14px Segoe UI';
        ctx.textAlign = 'left';
        ctx.fillText(`${label}: ${value}`, 80, legendY + i*25);
      });
    }

    // Sortable table
    function makeTableSortable() {
      const table = document.getElementById('findingsTable');
      const headers = table.querySelectorAll('th');
      headers.forEach((header, index) => {
        header.style.cursor = 'pointer';
        header.addEventListener('click', () => sortTable(index));
      });
    }

    let sortDirection = {};
    function sortTable(colIndex) {
      const table = document.getElementById('findingsTable');
      const tbody = table.tBodies[0];
      const rows = Array.from(tbody.rows);

      const dir = sortDirection[colIndex] === 'asc' ? 'desc' : 'asc';
      sortDirection = { [colIndex]: dir };

      rows.sort((a, b) => {
        let aVal = a.cells[colIndex].textContent.trim();
        let bVal = b.cells[colIndex].textContent.trim();

        if (colIndex === 1) { // Severity
          const sevOrder = { 'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'UNKNOWN': 0 };
          aVal = sevOrder[aVal] || 0;
          bVal = sevOrder[bVal] || 0;
        } else if (!isNaN(aVal) && !isNaN(bVal)) {
          aVal = parseFloat(aVal);
          bVal = parseFloat(bVal);
        }

        return dir === 'asc' ? aVal - bVal : bVal - aVal;
      });

      rows.forEach(row => tbody.appendChild(row));
    }

    // Risk score color
    document.addEventListener('DOMContentLoaded', function() {
      drawDonutChart();
      makeTableSortable();
      
      // Auto-expand first few sections
      document.querySelectorAll('.section')[0].classList.add('active');
      document.querySelectorAll('.section')[1].classList.add('active');
    });
  </script>
</body>
</html>
        HTML
      end
    end
  end
end

