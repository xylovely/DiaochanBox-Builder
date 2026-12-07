import { createDecipheriv } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'

const { BUILD_REQUEST, BUILD_REQUEST_KEY, GITHUB_REPOSITORY, GITHUB_REPOSITORY_OWNER, PRODUCTION, RUNNER_TEMP } = process.env
try {
  if (!/^[a-f0-9]{64}$/i.test(BUILD_REQUEST_KEY ?? '')) throw new Error()
  const encrypted = Buffer.from(BUILD_REQUEST, 'base64url')
  const decipher = createDecipheriv('aes-256-gcm', Buffer.from(BUILD_REQUEST_KEY, 'hex'), encrypted.subarray(0, 12))
  decipher.setAAD(Buffer.from(GITHUB_REPOSITORY))
  decipher.setAuthTag(encrypted.subarray(12, 28))
  const context = JSON.parse(Buffer.concat([decipher.update(encrypted.subarray(28)), decipher.final()]))
  const tag = context.tag.match(/^release-request\/v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))\/(draft|publish)\/[a-f0-9]{12}$/)
  if (!tag || context.version !== tag[1] || context.mode !== tag[2] ||
      (context.mode === 'publish') !== (PRODUCTION === 'true') ||
      !/^[a-f0-9]{40}$/.test(context.commit) || !['github', 'intranet'].includes(context.channel) ||
      ![context.source, context.destination].every(repo => /^[\w-]+\/[\w.-]+$/.test(repo) && repo.startsWith(`${GITHUB_REPOSITORY_OWNER}/`)) ||
      new Set([context.source, context.destination, GITHUB_REPOSITORY]).size !== 3 ||
      !Array.isArray(context.notes) || !context.notes.length ||
      !context.notes.every(note => typeof note === 'string' && note.trim())) throw new Error()
  writeFileSync(join(RUNNER_TEMP, 'release-request.json'), JSON.stringify(context), { mode: 0o600 })
} catch {
  throw new Error('Cannot authenticate the build request. Check the source workflow and BUILD_REQUEST_KEY.')
}
