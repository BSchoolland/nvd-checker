#!/usr/bin/env node
const https = require('https');
const Wappalyzer = require('wappalyzer');

const OSV_API = 'https://api.osv.dev/v1/query';
const WORDFENCE_API = 'https://www.wordfence.com/api/intelligence/v2/vulnerabilities/production';

// Cache for Wordfence data
let wordfenceCache = null;
let wordfenceCacheTime = 0;
const CACHE_TTL = 3600000; // 1 hour

async function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// Lookup WordPress plugin slug from name via WordPress.org API
async function lookupWPSlug(pluginName) {
  return new Promise((resolve) => {
    const url = `https://api.wordpress.org/plugins/info/1.2/?action=query_plugins&search=${encodeURIComponent(pluginName)}&per_page=1`;
    https.get(url, { headers: { 'User-Agent': 'NVD-Checker/1.0' } }, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          const result = JSON.parse(data);
          const plugin = result.plugins?.[0];
          if (plugin?.slug) resolve(plugin.slug);
          else resolve(null);
        } catch { resolve(null); }
      });
    }).on('error', () => resolve(null));
  });
}

// Fetch and cache Wordfence vulnerability database
async function getWordfenceData() {
  if (wordfenceCache && Date.now() - wordfenceCacheTime < CACHE_TTL) {
    return wordfenceCache;
  }
  return new Promise((resolve) => {
    https.get(WORDFENCE_API, { headers: { 'User-Agent': 'NVD-Checker/1.0' } }, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          const parsed = JSON.parse(data);
          if (parsed.errors) { resolve(null); return; }
          wordfenceCache = parsed;
          wordfenceCacheTime = Date.now();
          resolve(parsed);
        } catch { resolve(null); }
      });
    }).on('error', () => resolve(null));
  });
}

// Compare semver-like versions: returns -1 if a<b, 0 if equal, 1 if a>b
function compareVersions(a, b) {
  const pa = a.split('.').map(x => parseInt(x, 10) || 0);
  const pb = b.split('.').map(x => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const na = pa[i] || 0, nb = pb[i] || 0;
    if (na < nb) return -1;
    if (na > nb) return 1;
  }
  return 0;
}

// Check if version falls within a Wordfence affected range
function isVersionAffected(version, affectedVersions) {
  for (const range of Object.values(affectedVersions || {})) {
    const from = range.from_version === '*' ? '0' : range.from_version;
    const to = range.to_version;
    const fromCmp = compareVersions(version, from);
    const toCmp = compareVersions(version, to);
    const fromOk = range.from_inclusive ? fromCmp >= 0 : fromCmp > 0;
    const toOk = range.to_inclusive ? toCmp <= 0 : toCmp < 0;
    if (fromOk && toOk) return true;
  }
  return false;
}

// Query Wordfence for vulnerabilities affecting a WordPress plugin
async function checkWordfence(slug, version) {
  const data = await getWordfenceData();
  if (!data) return [];
  
  const vulns = [];
  for (const [id, vuln] of Object.entries(data)) {
    const software = vuln.software?.find(s => s.slug === slug && s.type === 'plugin');
    if (software && isVersionAffected(version, software.affected_versions)) {
      const score = vuln.cvss?.score || 5;
      let severity = 'LOW';
      if (score >= 9.0) severity = 'CRITICAL';
      else if (score >= 7.0) severity = 'HIGH';
      else if (score >= 4.0) severity = 'MEDIUM';
      vulns.push({
        id,
        cve: vuln.cve?.[0] || id,
        title: vuln.title,
        description: vuln.description?.slice(0, 2000) || vuln.title,
        score,
        severity,
        url: `https://www.wordfence.com/threat-intel/vulnerabilities/id/${id}`
      });
    }
  }
  return vulns.sort((a, b) => b.score - a.score);
}

// Wappalyzer category IDs that indicate npm packages
const NPM_CATEGORIES = new Set([
  59,  // javascript-libraries
  66,  // ui-frameworks
  12,  // javascript-frameworks
  19,  // miscellaneous (often JS tools)
]);

// Check if technology is a WordPress plugin based on Wappalyzer categories
function isWordPressPlugin(tech) {
  return tech.categories?.some(c => c.id === 87 || c.slug === 'wordpress-plugins');
}

// Check if technology is likely an npm package based on categories
function isNpmPackage(tech) {
  return tech.categories?.some(c => NPM_CATEGORIES.has(c.id));
}

// Normalize technology name/slug to npm package name
function normalizeToNpmName(tech) {
  // Use slug if available (more reliable), otherwise normalize name
  const base = tech.slug || tech.name;
  return base.toLowerCase().replace(/\.js$/i, '').replace(/\s+/g, '-');
}

// Query OSV API for vulnerabilities
async function queryOSV(ecosystem, packageName, version) {
  return new Promise((resolve, reject) => {
    const postData = JSON.stringify({
      package: { name: packageName, ecosystem: ecosystem },
      version: version
    });

    const options = {
      hostname: 'api.osv.dev',
      port: 443,
      path: '/v1/query',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(postData),
        'User-Agent': 'NVD-Checker/1.0'
      }
    };

    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          const parsed = JSON.parse(data);
          resolve(parsed);
        } catch (e) {
          reject(new Error(`Failed to parse OSV response: ${e.message}`));
        }
      });
    });

    req.on('error', reject);
    req.write(postData);
    req.end();
  });
}


// Parse CVSS vector string to extract base score
function parseCVSSVector(vectorStr) {
  if (!vectorStr) return null;
  
  // CVSS 3.x vectors contain metrics we can approximate a score from
  // Format: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N
  const metrics = {};
  const parts = vectorStr.split('/');
  for (const part of parts) {
    const [key, val] = part.split(':');
    if (key && val) metrics[key] = val;
  }
  
  // Simplified scoring based on key metrics
  let score = 5.0; // base
  if (metrics.AV === 'N') score += 1.5; // Network attack vector
  if (metrics.AC === 'L') score += 1.0; // Low complexity
  if (metrics.PR === 'N') score += 0.5; // No privileges required
  if (metrics.C === 'H') score += 1.0; // High confidentiality
  if (metrics.I === 'H') score += 1.0; // High integrity
  if (metrics.A === 'H') score += 0.5; // High availability
  
  return Math.min(10, score);
}

// Get severity info from OSV vulnerability
function getOSVSeverity(vuln) {
  // First try database_specific.severity - most reliable for classification
  if (vuln.database_specific?.severity) {
    const sev = vuln.database_specific.severity.toUpperCase();
    const normalizedSev = sev === 'MODERATE' ? 'MEDIUM' : sev;
    const scoreMap = { CRITICAL: 9.5, HIGH: 7.5, MEDIUM: 5.5, LOW: 2.5 };
    
    // Try to get actual CVSS score from severity array
    let actualScore = scoreMap[normalizedSev] || 5;
    if (vuln.severity && vuln.severity.length > 0) {
      for (const sevInfo of vuln.severity) {
        if (sevInfo.type === 'CVSS_V3' || sevInfo.type === 'CVSS_V4') {
          const parsed = parseCVSSVector(sevInfo.score);
          if (parsed) actualScore = parsed;
          break;
        }
      }
    }
    
    return { score: actualScore, severity: normalizedSev, version: '3.x' };
  }
  
  // Fallback to parsing CVSS vectors
  if (vuln.severity && vuln.severity.length > 0) {
    for (const sev of vuln.severity) {
      if (sev.type === 'CVSS_V3' || sev.type === 'CVSS_V4') {
        const score = parseCVSSVector(sev.score) || 5;
        let severity = 'LOW';
        if (score >= 9.0) severity = 'CRITICAL';
        else if (score >= 7.0) severity = 'HIGH';
        else if (score >= 4.0) severity = 'MEDIUM';
        return { score, severity, version: '3.x' };
      }
    }
  }
  
  return { score: 'N/A', severity: 'UNKNOWN', version: 'N/A' };
}

// Get severity info from NVD CVE
function getNVDSeverity(vuln) {
  const metrics = vuln.cve?.metrics;
  if (!metrics) return { score: 'N/A', severity: 'UNKNOWN', version: 'N/A' };
  
  if (metrics.cvssMetricV31?.[0]) {
    const cvss = metrics.cvssMetricV31[0].cvssData;
    return { score: cvss.baseScore, severity: cvss.baseSeverity, version: '3.1' };
  }
  if (metrics.cvssMetricV30?.[0]) {
    const cvss = metrics.cvssMetricV30[0].cvssData;
    return { score: cvss.baseScore, severity: cvss.baseSeverity, version: '3.0' };
  }
  if (metrics.cvssMetricV2?.[0]) {
    const cvss = metrics.cvssMetricV2[0].cvssData;
    return { score: cvss.baseScore, severity: cvss.baseSeverity || 'N/A', version: '2.0' };
  }
  return { score: 'N/A', severity: 'UNKNOWN', version: 'N/A' };
}

// Query NVD API with exact CPE match
async function queryNVDCPE(cpeName) {
  const NVD_API_BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
  return new Promise((resolve, reject) => {
    const url = `${NVD_API_BASE}?cpeName=${encodeURIComponent(cpeName)}`;
    const options = { headers: { 'User-Agent': 'NVD-Checker/1.0' } };

    https.get(url, options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch (e) {
          reject(new Error(`Failed to parse NVD response: ${e.message}`));
        }
      });
    }).on('error', reject);
  });
}

// Build versioned CPE from template
function buildVersionedCPE(cpeTemplate, version) {
  if (!cpeTemplate || !version) return null;
  const parts = cpeTemplate.split(':');
  if (parts.length >= 6) {
    parts[5] = version;
    return parts.join(':');
  }
  return null;
}

// Check a technology for vulnerabilities
async function checkTechnology(tech) {
  const results = [];
  
  console.log(`📦 ${tech.name} (v${tech.version})`);
  
  // Route based on Wappalyzer category
  
  // 1. WordPress plugins → Wordfence
  if (isWordPressPlugin(tech)) {
    const wpSlug = await lookupWPSlug(tech.name);
    if (wpSlug) {
      console.log(`   WordPress plugin: ${wpSlug}`);
      const wfVulns = await checkWordfence(wpSlug, tech.version);
      if (wfVulns.length > 0) {
        console.log(`   ⚠️  Found ${wfVulns.length} vulnerabilities (via Wordfence):\n`);
        for (const vuln of wfVulns.slice(0, 10)) {
          const icon = vuln.severity === 'CRITICAL' ? '🔴' :
                      vuln.severity === 'HIGH' ? '🟠' :
                      vuln.severity === 'MEDIUM' ? '🟡' : '⚪';
          console.log(`     ${icon} ${vuln.cve} [${vuln.severity}] (CVSS: ${vuln.score})`);
          results.push({
            technology: tech.name,
            version: tech.version,
            cve: vuln.cve,
            severity: vuln.severity,
            cvss: vuln.score,
            source: 'Wordfence',
            description: vuln.description,
            url: vuln.url
          });
        }
        if (wfVulns.length > 10) console.log(`     ... and ${wfVulns.length - 10} more`);
        console.log();
      } else {
        console.log(`   ✅ No vulnerabilities found in Wordfence\n`);
      }
      return results;
    }
  }
  
  // 2. JavaScript libraries/frameworks → npm + OSV
  if (isNpmPackage(tech)) {
    const npmName = normalizeToNpmName(tech);
    console.log(`   Package: npm/${npmName}`);
    
    try {
      const osvResult = await queryOSV('npm', npmName, tech.version);
      const vulns = osvResult.vulns || [];
      
      if (vulns.length > 0) {
        console.log(`   ⚠️  Found ${vulns.length} vulnerabilities (via OSV):\n`);
        
        const sorted = vulns.sort((a, b) => {
          const sA = getOSVSeverity(a);
          const sB = getOSVSeverity(b);
          return (sB.score === 'N/A' ? 0 : sB.score) - (sA.score === 'N/A' ? 0 : sA.score);
        });
        
        for (const vuln of sorted.slice(0, 10)) {
          const severity = getOSVSeverity(vuln);
          const icon = severity.severity === 'CRITICAL' ? '🔴' :
                      severity.severity === 'HIGH' ? '🟠' :
                      severity.severity === 'MEDIUM' ? '🟡' : '⚪';
          
          const cveId = vuln.aliases?.find(a => a.startsWith('CVE-')) || vuln.id;
          console.log(`     ${icon} ${cveId} [${severity.severity}] (CVSS: ${severity.score})`);
          
          const vulnUrl = vuln.references?.find(r => r.type === 'ADVISORY')?.url 
            || vuln.references?.[0]?.url 
            || `https://osv.dev/vulnerability/${vuln.id}`;
          results.push({
            technology: tech.name,
            version: tech.version,
            cve: cveId,
            severity: severity.severity,
            cvss: severity.score,
            source: 'OSV',
            description: (vuln.summary || vuln.details || '').slice(0, 2000),
            url: vulnUrl
          });
        }
        
        if (sorted.length > 10) {
          console.log(`     ... and ${sorted.length - 10} more`);
        }
        console.log();
      } else {
        console.log(`   ✅ No vulnerabilities found in OSV\n`);
      }
      return results;
    } catch (err) {
      console.log(`   ⚠️  OSV query failed: ${err.message}\n`);
    }
  }
  
  // 3. Try NVD with CPE if available
  if (tech.cpe) {
    const versionedCPE = buildVersionedCPE(tech.cpe, tech.version);
    if (versionedCPE) {
      console.log(`   Trying NVD CPE match: ${versionedCPE}`);
      
      try {
        const nvdResult = await queryNVDCPE(versionedCPE);
        const vulns = nvdResult.vulnerabilities || [];
        
        if (vulns.length > 0) {
          console.log(`   ⚠️  Found ${vulns.length} vulnerabilities (via NVD CPE):\n`);
          
          const sorted = vulns.sort((a, b) => {
            const sA = getNVDSeverity(a);
            const sB = getNVDSeverity(b);
            return (sB.score === 'N/A' ? 0 : sB.score) - (sA.score === 'N/A' ? 0 : sA.score);
          });
          
          for (const vuln of sorted.slice(0, 10)) {
            const severity = getNVDSeverity(vuln);
            const icon = severity.severity === 'CRITICAL' ? '🔴' :
                        severity.severity === 'HIGH' ? '🟠' :
                        severity.severity === 'MEDIUM' ? '🟡' : '⚪';
            
            console.log(`     ${icon} ${vuln.cve.id} [${severity.severity}] (CVSS: ${severity.score})`);
            
            results.push({
              technology: tech.name,
              version: tech.version,
              cve: vuln.cve.id,
              severity: severity.severity,
              cvss: severity.score,
              source: 'NVD-CPE',
              description: (vuln.cve.descriptions?.find(d => d.lang === 'en')?.value || vuln.cve.descriptions?.[0]?.value || '').slice(0, 2000),
              url: `https://nvd.nist.gov/vuln/detail/${vuln.cve.id}`
            });
          }
          
          if (sorted.length > 10) {
            console.log(`     ... and ${sorted.length - 10} more`);
          }
          console.log();
          return results;
        } else {
          console.log(`   ✅ No known vulnerabilities\n`);
          return results;
        }
      } catch (err) {
        console.log(`   ⚠️  NVD CPE query failed: ${err.message}\n`);
      }
    }
  }
  
  // 4. Fallback: Try npm for any unidentified technology
  const npmName = normalizeToNpmName(tech);
  console.log(`   Package: npm/${npmName} (fallback)`);
  
  try {
    const osvResult = await queryOSV('npm', npmName, tech.version);
    const vulns = osvResult.vulns || [];
    
    if (vulns.length > 0) {
      console.log(`   ⚠️  Found ${vulns.length} vulnerabilities (via OSV):\n`);
      
      const sorted = vulns.sort((a, b) => {
        const sA = getOSVSeverity(a);
        const sB = getOSVSeverity(b);
        return (sB.score === 'N/A' ? 0 : sB.score) - (sA.score === 'N/A' ? 0 : sA.score);
      });
      
      for (const vuln of sorted.slice(0, 10)) {
        const severity = getOSVSeverity(vuln);
        const icon = severity.severity === 'CRITICAL' ? '🔴' :
                    severity.severity === 'HIGH' ? '🟠' :
                    severity.severity === 'MEDIUM' ? '🟡' : '⚪';
        
        const cveId = vuln.aliases?.find(a => a.startsWith('CVE-')) || vuln.id;
        console.log(`     ${icon} ${cveId} [${severity.severity}] (CVSS: ${severity.score})`);
        
        const vulnUrl = vuln.references?.find(r => r.type === 'ADVISORY')?.url 
          || vuln.references?.[0]?.url 
          || `https://osv.dev/vulnerability/${vuln.id}`;
        results.push({
          technology: tech.name,
          version: tech.version,
          cve: cveId,
          severity: severity.severity,
          cvss: severity.score,
          source: 'OSV',
          description: (vuln.summary || vuln.details || '').slice(0, 2000),
          url: vulnUrl
        });
      }
      
      if (sorted.length > 10) {
        console.log(`     ... and ${sorted.length - 10} more`);
      }
      console.log();
    } else {
      console.log(`   ✅ No vulnerabilities found\n`);
    }
  } catch (err) {
    console.log(`   ⚠️  npm lookup failed - skipping\n`);
  }
  
  return results;
}

// Main scan function
async function scanUrl(url) {
  console.log(`\n🔎 Detecting technologies on ${url}...\n`);
  
  const wappalyzer = new Wappalyzer({ debug: false });
  
  try {
    await wappalyzer.init();
    const site = await wappalyzer.open(url);
    const results = await site.analyze();
    await wappalyzer.destroy();
    
    const technologies = results.technologies || [];
    
    // Filter to only those with version
    const checkable = technologies.filter(t => t.version);
    const versionless = technologies.filter(t => !t.version);
    
    console.log(`✅ Detected ${technologies.length} technologies:\n`);
    
    for (const tech of technologies) {
      const verStr = tech.version ? `v${tech.version}` : '(version unknown)';
      const pkgStr = tech.cpe ? '[CPE]' : '';
      console.log(`   • ${tech.name} ${verStr} ${pkgStr}`);
    }
    
    if (versionless.length > 0) {
      console.log(`\n⚠️  Skipping ${versionless.length} technologies without version info:`);
      console.log(`   ${versionless.map(t => t.name).join(', ')}`);
    }
    
    if (checkable.length === 0) {
      console.log('\n❌ No technologies with known versions to check.');
      return { technologies, vulnerabilities: [] };
    }
    
    console.log(`\n${'═'.repeat(80)}`);
    console.log(`🔍 Checking ${checkable.length} technologies with known versions...\n`);
    console.log('═'.repeat(80) + '\n');
    
    const allVulns = [];
    
    for (const tech of checkable) {
      const vulns = await checkTechnology(tech);
      allVulns.push(...vulns);
    }
    
    console.log('═'.repeat(80) + '\n');
    
    const criticalCount = allVulns.filter(v => v.severity === 'CRITICAL').length;
    const highCount = allVulns.filter(v => v.severity === 'HIGH').length;
    
    console.log(`📊 Summary:`);
    console.log(`   Total vulnerabilities: ${allVulns.length}`);
    if (criticalCount > 0) console.log(`   🔴 Critical: ${criticalCount}`);
    if (highCount > 0) console.log(`   🟠 High: ${highCount}`);
    console.log();
    
    // Output JSON array of all vulnerabilities
    console.log('📋 Vulnerabilities JSON:\n');
    console.log(JSON.stringify(allVulns, null, 2));
    
    return { technologies, vulnerabilities: allVulns };
    
  } catch (err) {
    await wappalyzer.destroy().catch(() => {});
    throw err;
  }
}

// CLI
const url = process.argv[2];
if (!url) {
  console.log('Usage: node index.js <url>');
  console.log('Example: node index.js https://example.com');
  process.exit(1);
}

scanUrl(url).catch(err => {
  console.error('Error:', err.message);
  process.exit(1);
});
