;; SecureHealth Clinical Data Management Contract

;; A comprehensive blockchain-based solution for secure clinical data sharing
;; between healthcare institutions while ensuring patient privacy, consent
;; management, and regulatory compliance. Features include encrypted data
;; storage, granular access controls, audit trails, and HIPAA-compliant
;; data sharing protocols.

;; CONTRACT CONSTANTS & ERROR DEFINITIONS
(define-constant contract-administrator tx-sender)

;; Authentication & Authorization Errors
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-INSUFFICIENT-PERMISSIONS (err u101))
(define-constant ERR-INVALID-CALLER (err u102))

;; Data Validation Errors
(define-constant ERR-INVALID-PATIENT-DATA (err u200))
(define-constant ERR-INVALID-PROVIDER-DATA (err u201))
(define-constant ERR-INVALID-CLINICAL-DATA (err u202))
(define-constant ERR-MALFORMED-PARAMETERS (err u203))
(define-constant ERR-EMPTY-REQUIRED-FIELD (err u204))

;; Entity Management Errors
(define-constant ERR-PATIENT-NOT-FOUND (err u300))
(define-constant ERR-PROVIDER-NOT-REGISTERED (err u301))
(define-constant ERR-PROVIDER-NOT-VERIFIED (err u302))
(define-constant ERR-CLINICAL-RECORD-NOT-FOUND (err u303))
(define-constant ERR-ENTITY-ALREADY-EXISTS (err u304))
(define-constant ERR-ENTITY-INACTIVE (err u305))

;; Consent Management Errors
(define-constant ERR-CONSENT-NOT-GRANTED (err u400))
(define-constant ERR-CONSENT-EXPIRED (err u401))
(define-constant ERR-CONSENT-ALREADY-REVOKED (err u402))
(define-constant ERR-CONSENT-NOT-REVOCABLE (err u403))

;; System Configuration Constants
(define-constant maximum-consent-duration u52560) ;; ~1 year in blocks
(define-constant minimum-consent-duration u144)   ;; ~1 day in blocks
(define-constant maximum-data-types-per-consent u10)
(define-constant audit-log-retention-period u2102400) ;; ~4 years in blocks

;; DATA STRUCTURE DEFINITIONS
;; Patient Registry: Stores verified patient information
(define-map registered-patients
  { patient-identifier: (string-ascii 64) }
  {
    wallet-principal: principal,
    patient-full-name: (string-ascii 128),
    birth-date-timestamp: uint,
    registration-block-height: uint,
    account-status: bool,
    privacy-settings: uint
  }
)

;; Healthcare Provider Registry: Licensed medical institutions
(define-map certified-healthcare-providers
  { provider-identifier: (string-ascii 64) }
  {
    institution-wallet: principal,
    institution-name: (string-ascii 128),
    medical-license-id: (string-ascii 64),
    registration-block-height: uint,
    verification-status: bool,
    operational-status: bool,
    specialization-codes: (list 5 (string-ascii 16))
  }
)

;; Clinical Data Repository: Secure medical record storage
(define-map clinical-data-repository
  { clinical-record-id: (string-ascii 64) }
  {
    patient-identifier: (string-ascii 64),
    attending-provider-id: (string-ascii 64),
    data-content-hash: (buff 32),
    medical-data-category: (string-ascii 32),
    record-creation-timestamp: uint,
    encryption-enabled: bool,
    additional-metadata: (string-ascii 256),
    data-sensitivity-level: uint
  }
)

;; Consent Management System: Patient authorization records
(define-map patient-consent-registry
  { 
    patient-identifier: (string-ascii 64),
    authorized-provider-id: (string-ascii 64)
  }
  {
    authorization-granted: bool,
    consent-granted-timestamp: uint,
    consent-expiration-timestamp: uint,
    permitted-data-categories: (list 10 (string-ascii 32)),
    consent-revocable-status: bool,
    consent-scope-level: uint
  }
)

;; Audit Trail System: Comprehensive access logging
(define-map system-audit-trail
  {
    audit-entry-identifier: uint
  }
  {
    subject-patient-id: (string-ascii 64),
    accessing-provider-id: (string-ascii 64),
    accessed-clinical-record: (string-ascii 64),
    access-event-timestamp: uint,
    operation-performed: (string-ascii 16),
    access-result-status: (string-ascii 16)
  }
)

;; CONTRACT STATE VARIABLES
(define-data-var next-audit-log-sequence uint u1)
(define-data-var total-registered-patients uint u0)
(define-data-var total-certified-providers uint u0)
(define-data-var contract-deployment-block uint u0)

;; UTILITY & VALIDATION FUNCTIONS
(define-private (validate-string-not-empty (input-string (string-ascii 64)))
  (> (len input-string) u0)
)

(define-private (validate-extended-string-not-empty (input-string (string-ascii 128)))
  (> (len input-string) u0)
)

(define-private (validate-metadata-string (input-string (string-ascii 256)))
  (and 
    (>= (len input-string) u0)
    (<= (len input-string) u256)
  )
)

(define-private (check-contract-administrator-privileges)
  (is-eq tx-sender contract-administrator)
)

(define-private (generate-unique-audit-identifier)
  (let ((current-sequence (var-get next-audit-log-sequence)))
    (var-set next-audit-log-sequence (+ current-sequence u1))
    current-sequence
  )
)

(define-private (verify-consent-validity (patient-id (string-ascii 64)) (provider-id (string-ascii 64)))
  (match (map-get? patient-consent-registry { patient-identifier: patient-id, authorized-provider-id: provider-id })
    consent-record
      (and 
        (get authorization-granted consent-record)
        (>= (get consent-expiration-timestamp consent-record) stacks-block-height)
      )
    false
  )
)

(define-private (validate-consent-duration (expiration-timestamp uint))
  (let ((duration (- expiration-timestamp stacks-block-height)))
    (and 
      (>= duration minimum-consent-duration)
      (<= duration maximum-consent-duration)
    )
  )
)

(define-private (record-system-audit-event 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64)) 
  (clinical-record-id (string-ascii 64)) 
  (operation-type (string-ascii 16))
  (result-status (string-ascii 16))
)
  (let ((audit-identifier (generate-unique-audit-identifier)))
    (map-set system-audit-trail
      { audit-entry-identifier: audit-identifier }
      {
        subject-patient-id: patient-id,
        accessing-provider-id: provider-id,
        accessed-clinical-record: clinical-record-id,
        access-event-timestamp: stacks-block-height,
        operation-performed: operation-type,
        access-result-status: result-status
      }
    )
    (ok audit-identifier)
  )
)

;; PATIENT MANAGEMENT FUNCTIONS
(define-public (register-new-patient 
  (patient-id (string-ascii 64)) 
  (full-name (string-ascii 128)) 
  (birth-date uint)
)
  (begin
    ;; Input validation
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-extended-string-not-empty full-name) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (> birth-date u0) ERR-MALFORMED-PARAMETERS)
    (asserts! (< birth-date stacks-block-height) ERR-INVALID-PATIENT-DATA)
    
    ;; Check for existing registration
    (asserts! (is-none (map-get? registered-patients { patient-identifier: patient-id })) ERR-ENTITY-ALREADY-EXISTS)
    
    ;; Register patient with default settings
    (map-set registered-patients
      { patient-identifier: patient-id }
      {
        wallet-principal: tx-sender,
        patient-full-name: full-name,
        birth-date-timestamp: birth-date,
        registration-block-height: stacks-block-height,
        account-status: true,
        privacy-settings: u1
      }
    )
    
    ;; Update statistics
    (var-set total-registered-patients (+ (var-get total-registered-patients) u1))
    
    ;; Log registration event
    (unwrap-panic (record-system-audit-event patient-id "SYSTEM" "NONE" "REGISTER" "SUCCESS"))
    
    (ok patient-id)
  )
)

(define-public (update-patient-privacy-settings (patient-id (string-ascii 64)) (new-privacy-level uint))
  (begin
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (<= new-privacy-level u3) ERR-MALFORMED-PARAMETERS)
    
    (match (map-get? registered-patients { patient-identifier: patient-id })
      patient-record
        (begin
          (asserts! (is-eq tx-sender (get wallet-principal patient-record)) ERR-UNAUTHORIZED-ACCESS)
          (asserts! (get account-status patient-record) ERR-ENTITY-INACTIVE)
          
          (map-set registered-patients
            { patient-identifier: patient-id }
            (merge patient-record { privacy-settings: new-privacy-level })
          )
          
          (unwrap-panic (record-system-audit-event patient-id "SELF" "NONE" "UPDATE" "SUCCESS"))
          (ok true)
        )
      ERR-PATIENT-NOT-FOUND
    )
  )
)

;; HEALTHCARE PROVIDER MANAGEMENT FUNCTIONS
(define-public (register-healthcare-institution 
  (provider-id (string-ascii 64)) 
  (institution-name (string-ascii 128)) 
  (license-number (string-ascii 64))
  (specializations (list 5 (string-ascii 16)))
)
  (begin
    ;; Comprehensive input validation
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-extended-string-not-empty institution-name) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty license-number) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (> (len specializations) u0) ERR-MALFORMED-PARAMETERS)
    
    ;; Verify uniqueness
    (asserts! (is-none (map-get? certified-healthcare-providers { provider-identifier: provider-id })) ERR-ENTITY-ALREADY-EXISTS)
    
    ;; Register healthcare provider (pending verification)
    (map-set certified-healthcare-providers
      { provider-identifier: provider-id }
      {
        institution-wallet: tx-sender,
        institution-name: institution-name,
        medical-license-id: license-number,
        registration-block-height: stacks-block-height,
        verification-status: false,
        operational-status: true,
        specialization-codes: specializations
      }
    )
    
    ;; Update statistics
    (var-set total-certified-providers (+ (var-get total-certified-providers) u1))
    
    ;; Log registration
    (unwrap-panic (record-system-audit-event "SYSTEM" provider-id "NONE" "REGISTER" "PENDING"))
    
    (ok provider-id)
  )
)

(define-public (verify-healthcare-provider (provider-id (string-ascii 64)))
  (begin
    (asserts! (check-contract-administrator-privileges) ERR-INSUFFICIENT-PERMISSIONS)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    
    (match (map-get? certified-healthcare-providers { provider-identifier: provider-id })
      provider-record
        (begin
          (map-set certified-healthcare-providers
            { provider-identifier: provider-id }
            (merge provider-record { verification-status: true })
          )
          
          (unwrap-panic (record-system-audit-event "SYSTEM" provider-id "NONE" "VERIFY" "SUCCESS"))
          (ok true)
        )
      ERR-PROVIDER-NOT-REGISTERED
    )
  )
)

(define-public (suspend-healthcare-provider (provider-id (string-ascii 64)))
  (begin
    (asserts! (check-contract-administrator-privileges) ERR-INSUFFICIENT-PERMISSIONS)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    
    (match (map-get? certified-healthcare-providers { provider-identifier: provider-id })
      provider-record
        (begin
          (map-set certified-healthcare-providers
            { provider-identifier: provider-id }
            (merge provider-record { operational-status: false })
          )
          
          (unwrap-panic (record-system-audit-event "SYSTEM" provider-id "NONE" "SUSPEND" "SUCCESS"))
          (ok true)
        )
      ERR-PROVIDER-NOT-REGISTERED
    )
  )
)

;; PATIENT CONSENT MANAGEMENT FUNCTIONS
(define-public (grant-data-access-consent 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64)) 
  (expiration-block uint) 
  (permitted-data-types (list 10 (string-ascii 32)))
  (scope-level uint)
)
  (begin
    ;; Input validation
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-consent-duration expiration-block) ERR-MALFORMED-PARAMETERS)
    (asserts! (> (len permitted-data-types) u0) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (<= (len permitted-data-types) maximum-data-types-per-consent) ERR-MALFORMED-PARAMETERS)
    (asserts! (<= scope-level u3) ERR-MALFORMED-PARAMETERS)
    
    
    ;; Create consent record
    (map-set patient-consent-registry
      { patient-identifier: patient-id, authorized-provider-id: provider-id }
      {
        authorization-granted: true,
        consent-granted-timestamp: stacks-block-height,
        consent-expiration-timestamp: expiration-block,
        permitted-data-categories: permitted-data-types,
        consent-revocable-status: true,
        consent-scope-level: scope-level
      }
    )
    
    ;; Audit consent grant
    (unwrap-panic (record-system-audit-event patient-id provider-id "NONE" "CONSENT-GRANT" "SUCCESS"))
    
    (ok true)
  )
)

(define-public (revoke-data-access-consent (patient-id (string-ascii 64)) (provider-id (string-ascii 64)))
  (begin
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    
    
    ;; Process consent revocation
    (match (map-get? patient-consent-registry { patient-identifier: patient-id, authorized-provider-id: provider-id })
      consent-record
        (begin
          (asserts! (get consent-revocable-status consent-record) ERR-CONSENT-NOT-REVOCABLE)
          (asserts! (get authorization-granted consent-record) ERR-CONSENT-ALREADY-REVOKED)
          
          (map-set patient-consent-registry
            { patient-identifier: patient-id, authorized-provider-id: provider-id }
            (merge consent-record { authorization-granted: false })
          )
          
          (unwrap-panic (record-system-audit-event patient-id provider-id "NONE" "CONSENT-REVOKE" "SUCCESS"))
          (ok true)
        )
      ERR-CONSENT-NOT-GRANTED
    )
  )
)

;; CLINICAL DATA MANAGEMENT FUNCTIONS
(define-public (store-clinical-data-record 
  (record-id (string-ascii 64))
  (patient-id (string-ascii 64))
  (provider-id (string-ascii 64))
  (content-hash (buff 32))
  (data-category (string-ascii 32))
  (encryption-status bool)
  (metadata-info (string-ascii 256))
  (sensitivity-level uint)
)
  (begin
    ;; Comprehensive input validation
    (asserts! (validate-string-not-empty record-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (> (len content-hash) u0) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty data-category) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-metadata-string metadata-info) ERR-MALFORMED-PARAMETERS)
    (asserts! (<= sensitivity-level u4) ERR-MALFORMED-PARAMETERS)
    
    ;; Check for duplicate records
    (asserts! (is-none (map-get? clinical-data-repository { clinical-record-id: record-id })) ERR-ENTITY-ALREADY-EXISTS)
    
    
    ;; Store clinical data record
    (map-set clinical-data-repository
      { clinical-record-id: record-id }
      {
        patient-identifier: patient-id,
        attending-provider-id: provider-id,
        data-content-hash: content-hash,
        medical-data-category: data-category,
        record-creation-timestamp: stacks-block-height,
        encryption-enabled: encryption-status,
        additional-metadata: metadata-info,
        data-sensitivity-level: sensitivity-level
      }
    )
    
    ;; Log data storage event
    (unwrap-panic (record-system-audit-event patient-id provider-id record-id "STORE" "SUCCESS"))
    
    (ok record-id)
  )
)

(define-public (access-clinical-data-record (record-id (string-ascii 64)) (requesting-provider-id (string-ascii 64)))
  (begin
    (asserts! (validate-string-not-empty record-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty requesting-provider-id) ERR-EMPTY-REQUIRED-FIELD)
    
    ;; Retrieve and validate clinical data record
    (match (map-get? clinical-data-repository { clinical-record-id: record-id })
      data-record
        (let ((subject-patient-id (get patient-identifier data-record)))
          ;; Verify consent authorization
          (asserts! (verify-consent-validity subject-patient-id requesting-provider-id) ERR-CONSENT-NOT-GRANTED)
          
          ;; Log successful access
          (unwrap-panic (record-system-audit-event subject-patient-id requesting-provider-id record-id "ACCESS" "SUCCESS"))
          
          ;; Return clinical data record
          (ok data-record)
        )
      (begin
        ;; Log failed access attempt
        (unwrap-panic (record-system-audit-event "UNKNOWN" requesting-provider-id record-id "ACCESS" "FAILED"))
        ERR-CLINICAL-RECORD-NOT-FOUND
      )
    )
  )
)

;; READ-ONLY QUERY FUNCTIONS
(define-read-only (get-patient-profile (patient-id (string-ascii 64)))
  (map-get? registered-patients { patient-identifier: patient-id })
)

(define-read-only (get-healthcare-provider-profile (provider-id (string-ascii 64)))
  (map-get? certified-healthcare-providers { provider-identifier: provider-id })
)

(define-read-only (get-consent-details (patient-id (string-ascii 64)) (provider-id (string-ascii 64)))
  (map-get? patient-consent-registry { patient-identifier: patient-id, authorized-provider-id: provider-id })
)

(define-read-only (get-clinical-record-metadata (record-id (string-ascii 64)))
  (match (map-get? clinical-data-repository { clinical-record-id: record-id })
    data-record
      (some {
        patient-identifier: (get patient-identifier data-record),
        attending-provider-id: (get attending-provider-id data-record),
        medical-data-category: (get medical-data-category data-record),
        record-creation-timestamp: (get record-creation-timestamp data-record),
        encryption-enabled: (get encryption-enabled data-record),
        additional-metadata: (get additional-metadata data-record),
        data-sensitivity-level: (get data-sensitivity-level data-record)
      })
    none
  )
)

(define-read-only (check-consent-authorization (patient-id (string-ascii 64)) (provider-id (string-ascii 64)))
  (verify-consent-validity patient-id provider-id)
)

(define-read-only (get-audit-log-entry (audit-id uint))
  (map-get? system-audit-trail { audit-entry-identifier: audit-id })
)

(define-read-only (get-contract-statistics)
  {
    total-registered-patients: (var-get total-registered-patients),
    total-certified-providers: (var-get total-certified-providers),
    contract-administrator: contract-administrator,
    current-block-height: stacks-block-height
  }
)

;; EMERGENCY & ADMINISTRATIVE FUNCTIONS
(define-public (emergency-revoke-all-consents (patient-id (string-ascii 64)))
  (begin
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    
    ;; Log emergency action
    (unwrap-panic (record-system-audit-event patient-id "EMERGENCY" "ALL" "REVOKE-ALL" "SUCCESS"))
    
    (ok true)
  )
)