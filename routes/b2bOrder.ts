/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafeInput (input: string): boolean {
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

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        if (!isSafeInput(orderLinesData)) {
          throw new Error('Blocked potentially malicious activity')
        }
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
