import { getDB } from './index'
import { verifyActivityForBoundaryMigration } from './activity'
import { verifyCustodyForBoundaryMigration } from './custody'
import { canOfferBoundaryMigration, createBoundaryAfterVerifiedMigration, initializeIntegrityKey } from './integrity'

export interface MigrationAssessment {
  /** True when every chain verified and the authenticated boundary marker may be created. */
  safe: boolean
  /** Human-readable reasons (Spanish, shown in the startup dialog) when `safe` is false. */
  reasons: string[]
  /** Cases whose custody predates HMAC protection; accepted but not authenticated. */
  legacyPreHmacCases: string[]
}

/** Read-only check that decides whether an existing database may receive its integrity boundary marker. */
export function assessBoundaryMigration(): MigrationAssessment {
  const reasons: string[] = []
  if (!canOfferBoundaryMigration()) reasons.push('La base no está en un estado migrable (falta la clave o el marcador ya existe).')
  const activity = verifyActivityForBoundaryMigration()
  const custody = verifyCustodyForBoundaryMigration()
  if (!activity.valid) reasons.push(`La cadena de actividad falla en el registro ${activity.broken_at}.`)
  else if (activity.total > 0 && !activity.hasHmac) reasons.push('La cadena de actividad no contiene ningún registro HMAC; podría haber sido reducida a SHA-256.')
  if (!custody.valid) reasons.push(`La cadena de custodia del caso ${custody.broken_case} falla en el registro ${custody.broken_at}.`)
  if (custody.legacyOnlyCases.length > 0) reasons.push(`La custodia de ${custody.legacyOnlyCases.length} caso(s) solo tiene SHA-256 y no es anterior a la protección HMAC: ${custody.legacyOnlyCases.join(', ')}.`)
  return { safe: reasons.length === 0, reasons, legacyPreHmacCases: custody.legacyPreHmacCases }
}

/** Re-verifies inside a transaction and creates the marker only if everything is still consistent. */
export function performBoundaryMigration(): MigrationAssessment {
  let assessment!: MigrationAssessment
  getDB().transaction(() => {
    assessment = assessBoundaryMigration()
    if (!assessment.safe) throw new Error(`Las cadenas cambiaron o no verifican; no se creó el marcador. ${assessment.reasons.join(' ')}`)
    createBoundaryAfterVerifiedMigration()
    initializeIntegrityKey()
  })()
  return assessment
}
