import type { ForensicAnalysis, PrimaryFinding } from '../types/forensics';

type FindingEvidence = Pick<ForensicAnalysis, 'eicar_test' | 'antivirus_scan' | 'threat_intel' | 'static_triage' | 'malconv_detection' | 'yara_detection' | 'primary_finding'>;

/** Return the server finding, or a concise equivalent for older/offline results. */
export function getPrimaryFinding(analysis: FindingEvidence): PrimaryFinding {
  if (analysis.primary_finding) return analysis.primary_finding;
  const scan = analysis.antivirus_scan;
  const detections = scan?.detections || [];
  if (scan?.status === 'DETECTED') {
    const names = [...new Set(detections.map(item => item.threat_name).filter(Boolean))].join(', ');
    const nonTestNames = detections.map(item => item.threat_name).filter(name => name && !name.toLowerCase().includes('eicar'));
    const eicarOnlyMatch = analysis.eicar_test?.status === 'MATCHED' && names.length > 0 && nonTestNames.length === 0;
    if (!eicarOnlyMatch) {
      return {
        status: 'DETECTED',
        title: 'Threat detected',
        message: `${scan.engine} identified ${nonTestNames.join(', ') || names || 'a threat'}.`,
        source: scan.engine
      };
    }
  }

  const staticFlag = analysis.static_triage.risk_index >= 25;
  const modelFlag = analysis.malconv_detection?.status === 'SCORED' && analysis.malconv_detection.label === 'MODEL_FLAG';
  const yaraMatches = analysis.yara_detection?.matches || [];
  const yaraFlag = yaraMatches.length > 0;
  const indicators = [
    ...(staticFlag ? ['static rules'] : []),
    ...(modelFlag ? ['MalConv model'] : []),
    ...(yaraFlag ? [`${yaraMatches.length} YARA match${yaraMatches.length === 1 ? '' : 'es'}`] : [])
  ];
  const indicatorPhrase = indicators.length < 2 ? indicators[0] || '' : indicators.length === 2 ? `${indicators[0]} and ${indicators[1]}` : `${indicators.slice(0, -1).join(', ')}, and ${indicators[indicators.length - 1]}`;
  if (analysis.eicar_test?.status === 'MATCHED') {
    if (staticFlag || modelFlag || yaraFlag) {
      return {
        status: 'NEEDS_REVIEW',
        title: 'EICAR test pattern found',
        message: 'The exact EICAR antivirus test pattern matched.',
        source: 'Exact pattern plus secondary checks'
      };
    }
    return {
      status: 'TEST_PATTERN',
      title: 'EICAR test pattern found',
      message: 'The exact EICAR antivirus test pattern matched.',
      source: 'Exact byte signature'
    };
  }

  if (analysis.threat_intel?.status === 'FOUND') {
    const family = analysis.threat_intel.signature || 'a known sample';
    const firstSeen = analysis.threat_intel.first_seen ? ` (first seen ${analysis.threat_intel.first_seen} UTC)` : '';
    return {
      status: 'THREAT_INTEL_MATCH',
      title: 'Known hash match',
      message: `MalwareBazaar lists this SHA-256 as ${family}${firstSeen}.`,
      source: 'MalwareBazaar hash record'
    };
  }

  if (scan?.status === 'NO_DETECTION') {
    if (staticFlag || modelFlag || yaraFlag) {
      return {
        status: 'NEEDS_REVIEW',
        title: 'Needs review',
        message: `Flagged by ${indicatorPhrase}.`,
        source: 'Defender and secondary checks'
      };
    }
    return {
      status: 'NO_DETECTION',
      title: 'No Defender match',
      message: `Defender reported no matching signature. Static triage score: ${analysis.static_triage.risk_index}/100.`,
      source: scan.engine
    };
  }

  if (staticFlag || modelFlag || yaraFlag) {
    return {
      status: 'NEEDS_REVIEW',
      title: 'Needs review',
      message: `Flagged by ${indicatorPhrase}.`,
      source: 'Static checks and MalConv model'
    };
  }
  return {
    status: 'UNVERIFIED',
    title: 'No findings recorded',
    message: 'No findings were recorded by the checks that returned results.',
    source: 'Available checks'
  };
}
