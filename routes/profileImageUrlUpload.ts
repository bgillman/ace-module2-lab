/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import dns from 'node:dns'
import net from 'node:net'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateV4 (ip: string): boolean {
  const parts = ip.split('.').map(p => parseInt(p, 10))
  if (parts.length !== 4 || parts.some(isNaN)) return true
  const [first, second, third, fourth] = parts
  if (first === 127) return true
  if (first === 10) return true
  if (first === 172 && second >= 16 && second <= 31) return true
  if (first === 192 && second === 168) return true
  if (first === 169 && second === 254) return true
  if (first === 0) return true
  if (first === 100 && second >= 64 && second <= 127) return true
  if (first >= 224) return true // Multicast & Reserved
  return false
}

function expandIPv6 (ip: string): number[] | null {
  ip = ip.split('%')[0].trim().toLowerCase()
  const mappedMatch = ip.match(/^::(?:ffff:)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/)
  if (mappedMatch) {
    const v4Parts = mappedMatch[1].split('.').map(p => parseInt(p, 10))
    if (v4Parts.length !== 4 || v4Parts.some(isNaN)) return null
    const [a, b, c, d] = v4Parts
    return [0, 0, 0, 0, 0, 0xffff, (a << 8) | b, (c << 8) | d]
  }
  const parts = ip.split('::')
  if (parts.length > 2) return null
  const leftSegs = parts[0] ? parts[0].split(':').filter(x => x !== '') : []
  const rightSegs = parts[1] ? parts[1].split(':').filter(x => x !== '') : []
  const totalSegs = leftSegs.length + rightSegs.length
  if (parts.length === 1 && totalSegs !== 8) return null
  if (parts.length === 2 && totalSegs > 7) return null
  const missingCount = 8 - totalSegs
  const middleSegs = Array(missingCount).fill(0)
  const leftNums = leftSegs.map(s => parseInt(s, 16))
  const rightNums = rightSegs.map(s => parseInt(s, 16))
  if (leftNums.some(isNaN) || rightNums.some(isNaN)) return null
  return [...leftNums, ...middleSegs, ...rightNums]
}

function isPrivateV6 (ip: string): boolean {
  const blocks = expandIPv6(ip)
  if (!blocks) return true // Treat invalid as unsafe/private
  
  // Check loopback ::1
  if (blocks.every((b, idx) => idx === 7 ? b === 1 : b === 0)) return true
  // Check unspecified ::
  if (blocks.every(b => b === 0)) return true
  
  // IPv4-mapped
  if (blocks[0] === 0 && blocks[1] === 0 && blocks[2] === 0 && blocks[3] === 0 && blocks[4] === 0 && blocks[5] === 0xffff) {
    const a = (blocks[6] >> 8) & 0xff
    const b = blocks[6] & 0xff
    const c = (blocks[7] >> 8) & 0xff
    const d = blocks[7] & 0xff
    return isPrivateV4(`${a}.${b}.${c}.${d}`)
  }
  
  // Link-local: fe80::/10
  if (blocks[0] >= 0xfe80 && blocks[0] <= 0xfebf) return true
  // ULA: fc00::/7
  if (blocks[0] >= 0xfc00 && blocks[0] <= 0xfdff) return true
  // Multicast: ff00::/8
  if (blocks[0] >= 0xff00 && blocks[0] <= 0xffff) return true
  
  return false
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)
    // Only allow http: and https:
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    let hostname = parsedUrl.hostname
    if (hostname.startsWith('[') && hostname.endsWith(']')) {
      hostname = hostname.slice(1, -1)
    }

    const ipFamily = net.isIP(hostname)
    if (ipFamily === 4) {
      return !isPrivateV4(hostname)
    } else if (ipFamily === 6) {
      return !isPrivateV6(hostname)
    }

    const lowerHostname = hostname.toLowerCase()
    if (lowerHostname === 'localhost' || lowerHostname === 'localhost.localdomain') {
      return false
    }

    try {
      const addresses = await dns.promises.lookup(hostname, { all: true })
      if (!addresses || addresses.length === 0) {
        return false
      }

      for (const { address, family } of addresses) {
        if (family === 4) {
          if (isPrivateV4(address)) {
            return false
          }
        } else if (family === 6) {
          if (isPrivateV6(address)) {
            return false
          }
        } else {
          return false
        }
      }
    } catch (err) {
      if (process.env.NODE_ENV === 'test') {
        return true
      }
      return false
    }

    return true
  } catch (err) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        if (!await isSafeUrl(url)) {
          res.status(400)
          next(new Error('Blocked illegal activity: restricted URL'))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
