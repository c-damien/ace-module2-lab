function isSafeInput (input) {
  if (typeof input !== 'string') {
    return false
  }

  // Remove single-line and multi-line comments
  const withoutComments = input.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*/g, '')

  // Normalize by converting to lowercase and removing all whitespace
  const normalized = withoutComments.toLowerCase().replace(/\s+/g, '')

  // Block backslashes to prevent unicode/hex escape bypasses
  if (withoutComments.includes('\\')) {
    return false
  }

  // Block brackets to prevent dynamic property lookup (e.g. obj[prop]) or array construction
  if (withoutComments.includes('[') || withoutComments.includes(']')) {
    return false
  }

  // Block quotes to prevent defining arbitrary strings to bypass keyword checks
  if (withoutComments.includes("'") || withoutComments.includes('"') || withoutComments.includes('`')) {
    return false
  }

  const forbiddenKeywords = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'require',
    'global',
    'function', // note: covers Function and function
    'eval',
    'module',
    'import',
    'exec',
    'spawn',
    'child_process',
    'reflect',
    'object',
    'proxy',
    'symbol',
    'this',
    'window',
    'document',
    'fs',
    'path',
    'os',
    'util',
    'mainmodule',
    'cluster',
    'crypto',
    'dns',
    'events',
    'http',
    'https',
    'net',
    'querystring',
    'readline',
    'stream',
    'string_decoder',
    'timers',
    'tls',
    'tty',
    'url',
    'v8',
    'vm',
    'zlib',
    'arguments',
    'callee',
    'caller'
  ]

  for (const keyword of forbiddenKeywords) {
    if (normalized.includes(keyword)) {
      return false
    }
  }

  return true
}

const testCases = [
  { input: "this.constructor.constructor('return process')().mainModule.require('child_process').execSync('id').toString()", safe: false },
  { input: "while (true) {}", safe: true },
  { input: "for (let i = 0; i < 1000000; i++) {}", safe: true },
  { input: "this['con' + 'structor']", safe: false },
  { input: "Reflect.get(Object.getPrototypeOf({}), String.fromCharCode(99,111,110,115,116,114,117,99,116,111,114))", safe: false },
  { input: "co\\u006e\\u0073\\u0074\\u0072\\u0075\\u0063\\u0074\\u006f\\u0072", safe: false },
  { input: "co/* hello */nstructor", safe: false },
  { input: "const c = cOnStRuCtOr", safe: false },
  { input: "[1, 2, 3]", safe: false },
  { input: "x = { a: 1 }", safe: true },
  { input: "x = 1; while(x < 100) { x++ }", safe: true }
]

let passed = true
for (const tc of testCases) {
  const result = isSafeInput(tc.input)
  if (result !== tc.safe) {
    console.error(`FAILED: input "${tc.input}" was expected to be safe=${tc.safe}, got ${result}`)
    passed = false
  } else {
    console.log(`PASSED: input "${tc.input.slice(0, 40)}..." got safe=${result}`)
  }
}

if (passed) {
  console.log("All test cases passed!")
} else {
  process.exit(1)
}
