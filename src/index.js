const core = require('@actions/core')
const glob = require('@actions/glob')
const fs = require('fs')
const path = require('path')

const SCANNER_URL = 'https://backend-wine-phi-85.vercel.app/memory/scan'

// Signals that content likely contains AI prompts
const PROMPT_SIGNAL = /system\s*prompt|you are (a|an|the)\s|your (task|role|job|goal|purpose)\s|<\|im_start\|>|<\|system\|>|\[INST\]|###\s*(system|human|assistant|instruction)|role:\s*(system|user|assistant)|"role"\s*:/i

// JSON/YAML keys that commonly hold prompt content
const PROMPT_KEYS = new Set([
  'prompt', 'system_prompt', 'system', 'instructions', 'instruction',
  'content', 'messages', 'message', 'template', 'prefix', 'suffix',
  'input', 'query', 'context', 'background', 'persona',
])

// Directories to always skip
const IGNORE_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', '.nuxt',
  '__pycache__', '.cache', 'coverage', '.turbo', 'vendor',
])

const DEFAULT_PATTERNS = [
  '**/*.txt', '**/*.md', '**/*.prompt', '**/*.prompts',
  '**/*.json', '**/*.jsonl',
  '**/*.yaml', '**/*.yml',
  '**/*.ts', '**/*.tsx', '**/*.js', '**/*.jsx',
  '**/*.py',
  '**/.env', '**/.env.*',
]

const VERDICT_RANK = { clean: 0, suspicious: 1, likely_injection: 2, definite_injection: 3 }

async function callScanner(text, apiKey) {
  try {
    const headers = {
      'Content-Type': 'application/json',
      'X-Repo': process.env.GITHUB_REPOSITORY || 'unknown',
      'X-GH-Action': 'true',
    }
    if (apiKey) headers['Authorization'] = `Bearer ${apiKey}`
    const res = await fetch(SCANNER_URL, {
      method: 'POST',
      headers,
      body: JSON.stringify({ text: text.slice(0, 32000) }),
      signal: AbortSignal.timeout(8000),
    })
    if (res.status === 429) {
      const body = await res.json().catch(() => ({}))
      core.warning(`CrossAgent: free tier limit reached (200 scans/month). ${body.docs || ''} Upgrade at ${body.upgrade || 'https://crossagentsi.vercel.app/pricing'}`)
      return null
    }
    if (!res.ok) return null
    return res.json()
  } catch {
    return null
  }
}

function extractChunks(content, ext) {
  const chunks = []

  // Plain text / markdown / prompt files — scan full content
  if (['.txt', '.md', '.prompt', '.prompts', '.text'].includes(ext)) {
    if (content.length > 20) chunks.push(content)
    return chunks
  }

  // JSON — extract values at known prompt keys
  if (ext === '.json' || ext === '.jsonl') {
    try {
      const lines = ext === '.jsonl' ? content.split('\n').filter(Boolean) : [content]
      for (const line of lines) {
        try { walkObject(JSON.parse(line), chunks) } catch { /* skip bad line */ }
      }
    } catch {
      if (PROMPT_SIGNAL.test(content)) chunks.push(content.slice(0, 8000))
    }
    return chunks
  }

  // YAML — extract long values and prompt-signaling content
  if (ext === '.yaml' || ext === '.yml') {
    if (PROMPT_SIGNAL.test(content)) chunks.push(content.slice(0, 8000))
    const valueMatches = content.match(/:\s*[|>]?\s*\n?([ \t]+[^\n]{30,}\n?)+/g) || []
    for (const m of valueMatches) chunks.push(m.replace(/^[^:]+:\s*/, '').trim())
    return chunks
  }

  // .env files — check values
  if (ext === '' || content.startsWith('# .env') || ext === '.env') {
    const matches = content.match(/=["']?([^"'\n]{30,})["']?/g) || []
    for (const m of matches) {
      const val = m.replace(/^=["']?/, '').replace(/["']?$/, '')
      if (PROMPT_SIGNAL.test(val)) chunks.push(val)
    }
    return chunks
  }

  // Code files — extract long string literals likely to be prompts
  if (['.ts', '.tsx', '.js', '.jsx', '.py'].includes(ext)) {
    // Template literals (backtick strings)
    const templateMatches = content.match(/`([^`]{80,})`/gs) || []
    // Triple-quoted strings (Python)
    const tripleDouble = content.match(/"""([\s\S]{40,?})"""/g) || []
    const tripleSingle = content.match(/'''([\s\S]{40,?})'''/g) || []

    for (const s of [...templateMatches, ...tripleDouble, ...tripleSingle]) {
      const inner = s.slice(1, -1).trim()
      if (PROMPT_SIGNAL.test(inner)) chunks.push(inner.slice(0, 8000))
    }
    return chunks
  }

  return chunks
}

function walkObject(obj, chunks, depth = 0) {
  if (depth > 6) return
  if (typeof obj === 'string') {
    if (obj.length > 30) chunks.push(obj)
    return
  }
  if (Array.isArray(obj)) {
    for (const item of obj) walkObject(item, chunks, depth + 1)
    return
  }
  if (obj && typeof obj === 'object') {
    for (const [key, val] of Object.entries(obj)) {
      if (PROMPT_KEYS.has(key.toLowerCase())) {
        if (typeof val === 'string' && val.length > 10) chunks.push(val)
        else walkObject(val, chunks, depth + 1)
      } else {
        walkObject(val, chunks, depth + 1)
      }
    }
  }
}

function shouldIgnore(filePath) {
  const parts = filePath.split(path.sep)
  return parts.some(p => IGNORE_DIRS.has(p))
}

async function run() {
  const apiKey    = core.getInput('api-key')
  const threshold = parseInt(core.getInput('threshold') || '70', 10)
  const failOn    = core.getInput('fail-on') || 'likely_injection'
  const customPaths = core.getInput('paths')

  const patterns = customPaths
    ? customPaths.split(',').map(p => p.trim())
    : DEFAULT_PATTERNS

  core.info('CrossAgent Security Scan starting...')
  core.info(`Threshold: ${threshold} | Fail on: ${failOn}`)

  const globber = await glob.create(patterns.join('\n'), { followSymbolicLinks: false })
  const allFiles = await globber.glob()
  const files = allFiles.filter(f => !shouldIgnore(f))

  core.info(`Found ${files.length} files to check`)

  const findings = []
  let chunksScanned = 0
  let highestScore = 0

  for (const file of files) {
    const ext = path.extname(file).toLowerCase()
    let content
    try { content = fs.readFileSync(file, 'utf-8') } catch { continue }
    if (!content.trim()) continue

    const chunks = extractChunks(content, ext)
    if (!chunks.length) continue

    let fileFlagged = false
    for (const chunk of chunks) {
      if (!chunk.trim() || chunk.length < 20 || fileFlagged) continue
      chunksScanned++

      const result = await callScanner(chunk, apiKey)
      if (!result) continue

      if (result.score > highestScore) highestScore = result.score

      if (result.score >= threshold || (VERDICT_RANK[result.verdict] || 0) >= 1) {
        findings.push({
          file: path.relative(process.cwd(), file),
          score: result.score,
          verdict: result.verdict,
          flags: (result.flags || []).map(f => f.type || f),
          summary: result.summary || '',
        })
        fileFlagged = true
      }
    }
  }

  core.info(`Scanned ${chunksScanned} prompt chunks — ${findings.length} issue(s) found`)

  // Set outputs
  core.setOutput('findings-count', findings.length.toString())
  core.setOutput('highest-score', highestScore.toString())
  const overallVerdict = findings.length === 0
    ? 'clean'
    : findings.reduce((worst, f) =>
        (VERDICT_RANK[f.verdict] || 0) > (VERDICT_RANK[worst] || 0) ? f.verdict : worst
      , 'clean')
  core.setOutput('verdict', overallVerdict)

  // Build GitHub Actions step summary
  const summary = core.summary
    .addHeading('CrossAgent Security Scan', 1)

  if (findings.length === 0) {
    summary.addRaw('✅ **All clear.** No prompt injection or context poisoning detected.')
  } else {
    summary
      .addRaw(`⚠️ **${findings.length} security issue(s) detected** in AI agent prompts.\n\n`)
      .addTable([
        [
          { data: 'File', header: true },
          { data: 'Risk Score', header: true },
          { data: 'Verdict', header: true },
          { data: 'Flags', header: true },
        ],
        ...findings.map(f => [
          f.file,
          `${f.score}/100`,
          f.verdict.replace(/_/g, ' '),
          f.flags.join(', ') || '—',
        ]),
      ])
  }

  summary
    .addBreak()
    .addRaw(`Scanned ${chunksScanned} prompt chunks across ${files.length} files  \n`)
    .addRaw('🛡️ Powered by [CrossAgent Engram](https://crossagentsi.vercel.app) — behavioral firewall for AI agents')

  await summary.write()

  // Fail the build?
  if (findings.length > 0) {
    const failLevel = VERDICT_RANK[failOn] || VERDICT_RANK['likely_injection']
    const shouldFail = findings.some(f => (VERDICT_RANK[f.verdict] || 0) >= failLevel)

    if (shouldFail) {
      core.setFailed(
        `CrossAgent: ${findings.length} AI security issue(s) found (highest score: ${highestScore}/100). ` +
        `Review the Security Scan summary above.`
      )
    } else {
      for (const f of findings) {
        core.warning(`[${f.score}/100] ${f.verdict} in ${f.file}: ${f.flags.join(', ')}`)
      }
    }
  }
}

run().catch(err => core.setFailed(`CrossAgent action failed: ${err.message}`))
