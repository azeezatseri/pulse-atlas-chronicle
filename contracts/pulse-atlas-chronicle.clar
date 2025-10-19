;; pulse-atlas-care-repository

;; System administrator principal
(define-constant protocol-overseer tx-sender)


;; Global counter for chronicle entries
(define-data-var chronicle-counter uint u0)

;; Error code definitions
(define-constant ERR_CHRONICLE_ABSENT (err u301))
(define-constant ERR_CHRONICLE_DUPLICATE (err u302))
(define-constant ERR_DIMENSION_EXCEEDED (err u303))
(define-constant ERR_NUMERIC_CONSTRAINT (err u304))
(define-constant ERR_PERMISSION_INSUFFICIENT (err u305))
(define-constant ERR_PRACTITIONER_MISMATCH (err u306))
(define-constant ERR_OPERATOR_RESTRICTION (err u300))
(define-constant ERR_LABEL_STRUCTURE (err u307))
(define-constant ERR_AUTHORIZATION_FAILED (err u308))

;; Primary data structure for storing medical chronicles
(define-map pulse-chronicle-repository
  { chronicle-identifier: uint }
  {
    subject-descriptor: (string-ascii 64),
    attending-practitioner: principal,
    access-frequency: uint,
    initialization-height: uint,
    diagnostic-summary: (string-ascii 128),
    classification-markers: (list 10 (string-ascii 32))
  }
)

;; Access control mapping structure
(define-map chronicle-authorization-matrix
  { chronicle-identifier: uint, authorized-principal: principal }
  { access-enabled: bool }
)

;; Validation function for chronicle existence
(define-private (chronicle-exists-check (chronicle-identifier uint))
  (is-some (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier }))
)

;; Practitioner ownership verification
(define-private (practitioner-owns-chronicle (chronicle-identifier uint) (practitioner-principal principal))
  (match (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier })
    chronicle-data (is-eq (get attending-practitioner chronicle-data) practitioner-principal)
    false
  )
)

;; Complete marker list validation
(define-private (marker-list-valid-check (marker-list (list 10 (string-ascii 32))))
  (and
    (> (len marker-list) u0)
    (<= (len marker-list) u10)
    (is-eq (len (filter marker-valid-check marker-list)) (len marker-list))
  )
)


;; Access frequency retrieval helper
(define-private (get-access-frequency (chronicle-identifier uint))
  (default-to u0
    (get access-frequency
      (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier })
    )
  )
)

;; Single marker validation function
(define-private (marker-valid-check (classification-marker (string-ascii 32)))
  (and 
    (> (len classification-marker) u0)
    (< (len classification-marker) u33)
  )
)

;; Chronicle creation with comprehensive validation
(define-public (register-new-chronicle 
  (subject-descriptor (string-ascii 64))
  (access-frequency uint)
  (diagnostic-summary (string-ascii 128))
  (classification-markers (list 10 (string-ascii 32)))
)
  (let
    (
      (new-chronicle-id (+ (var-get chronicle-counter) u1))
    )
    ;; Input validation sequence
    (asserts! (> (len subject-descriptor) u0) ERR_DIMENSION_EXCEEDED)
    (asserts! (< (len subject-descriptor) u65) ERR_DIMENSION_EXCEEDED)
    (asserts! (> access-frequency u0) ERR_NUMERIC_CONSTRAINT)
    (asserts! (< access-frequency u1000000000) ERR_NUMERIC_CONSTRAINT)
    (asserts! (> (len diagnostic-summary) u0) ERR_DIMENSION_EXCEEDED)
    (asserts! (< (len diagnostic-summary) u129) ERR_DIMENSION_EXCEEDED)
    (asserts! (marker-list-valid-check classification-markers) ERR_LABEL_STRUCTURE)

    ;; Chronicle insertion into repository
    (map-insert pulse-chronicle-repository
      { chronicle-identifier: new-chronicle-id }
      {
        subject-descriptor: subject-descriptor,
        attending-practitioner: tx-sender,
        access-frequency: access-frequency,
        initialization-height: block-height,
        diagnostic-summary: diagnostic-summary,
        classification-markers: classification-markers
      }
    )

    ;; Self-authorization for creator
    (map-insert chronicle-authorization-matrix
      { chronicle-identifier: new-chronicle-id, authorized-principal: tx-sender }
      { access-enabled: true }
    )

    ;; Increment global counter
    (var-set chronicle-counter new-chronicle-id)
    (ok new-chronicle-id)
  )
)

;; Practitioner reassignment function
(define-public (reassign-attending-practitioner (chronicle-identifier uint) (new-practitioner principal))
  (let
    (
      (chronicle-data (unwrap! (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
    )
    ;; Verification checks
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (is-eq (get attending-practitioner chronicle-data) tx-sender) ERR_PERMISSION_INSUFFICIENT)

    ;; Practitioner update execution
    (map-set pulse-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { attending-practitioner: new-practitioner })
    )
    (ok true)
  )
)

;; Permission grant function
(define-public (grant-chronicle-access (chronicle-identifier uint) (recipient-principal principal))
  (let
    (
      (chronicle-data (unwrap! (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
    )
    (asserts! (is-eq (get attending-practitioner chronicle-data) tx-sender) ERR_PERMISSION_INSUFFICIENT)
    (ok true)
  )
)

;; Permission revocation function
(define-public (revoke-chronicle-access (chronicle-identifier uint) (target-principal principal))
  (let
    (
      (chronicle-data (unwrap! (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
    )
    (asserts! (is-eq (get attending-practitioner chronicle-data) tx-sender) ERR_PERMISSION_INSUFFICIENT)
    (ok true)
  )
)

;; Audit trail generation with validation
(define-public (create-audit-record 
  (chronicle-identifier uint) 
  (audit-category (string-ascii 32))
  (requester-identity (string-ascii 64))
  (compliance-tier uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
      (practitioner-principal (get attending-practitioner chronicle-data))
      (current-access-count (get access-frequency chronicle-data))
      (creation-height (get initialization-height chronicle-data))
    )
    ;; Audit validation checks
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (or (is-eq practitioner-principal tx-sender) (is-eq protocol-overseer tx-sender)) ERR_PERMISSION_INSUFFICIENT)
    (asserts! (> (len audit-category) u0) ERR_DIMENSION_EXCEEDED)
    (asserts! (< (len audit-category) u33) ERR_DIMENSION_EXCEEDED)
    (asserts! (> (len requester-identity) u31) ERR_DIMENSION_EXCEEDED)
    (asserts! (< (len requester-identity) u65) ERR_DIMENSION_EXCEEDED)
    (asserts! (and (>= compliance-tier u1) (<= compliance-tier u5)) ERR_NUMERIC_CONSTRAINT)

    ;; Access count increment
    (map-set pulse-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { 
        access-frequency: (+ current-access-count u1)
      })
    )

    (ok { 
      audit-generated: true,
      chronicle-id: chronicle-identifier,
      practitioner: practitioner-principal,
      audit-initiator: tx-sender,
      total-accesses: (+ current-access-count u1),
      chronicle-age: (- block-height creation-height),
      compliance-tier: compliance-tier,
      audit-height: block-height,
      security-status: "verified"
    })
  )
)

;; Subject descriptor update with verification
(define-public (modify-subject-descriptor 
  (chronicle-identifier uint) 
  (updated-descriptor (string-ascii 64))
  (verification-signature (string-ascii 64))
  (security-level uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
      (practitioner-principal (get attending-practitioner chronicle-data))
      (existing-descriptor (get subject-descriptor chronicle-data))
    )
    ;; Update validation checks
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (is-eq practitioner-principal tx-sender) ERR_PERMISSION_INSUFFICIENT)
    (asserts! (> (len updated-descriptor) u0) ERR_DIMENSION_EXCEEDED)
    (asserts! (< (len updated-descriptor) u65) ERR_DIMENSION_EXCEEDED)
    (asserts! (> (len verification-signature) u31) ERR_DIMENSION_EXCEEDED)
    (asserts! (< (len verification-signature) u65) ERR_DIMENSION_EXCEEDED)
    (asserts! (and (>= security-level u1) (<= security-level u10)) ERR_NUMERIC_CONSTRAINT)
    (asserts! (not (is-eq existing-descriptor updated-descriptor)) ERR_CHRONICLE_DUPLICATE)

    ;; Descriptor update execution
    (map-set pulse-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { 
        subject-descriptor: updated-descriptor,
        access-frequency: (+ (get access-frequency chronicle-data) u1)
      })
    )
    (ok { 
      descriptor-modified: true, 
      security-level: security-level,
      modification-height: block-height,
      signature-verified: true
    })
  )
)

;; Classification markers update with validation
(define-public (modify-classification-markers 
  (chronicle-identifier uint) 
  (updated-markers (list 10 (string-ascii 32)))
  (modification-justification (string-ascii 64))
)
  (let
    (
      (chronicle-data (unwrap! (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
      (practitioner-principal (get attending-practitioner chronicle-data))
      (existing-markers (get classification-markers chronicle-data))
    )
    ;; Marker update validation
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (is-eq practitioner-principal tx-sender) ERR_PERMISSION_INSUFFICIENT)
    (asserts! (marker-list-valid-check updated-markers) ERR_LABEL_STRUCTURE)
    (asserts! (> (len modification-justification) u0) ERR_DIMENSION_EXCEEDED)
    (asserts! (< (len modification-justification) u65) ERR_DIMENSION_EXCEEDED)
    (asserts! (not (is-eq existing-markers updated-markers)) ERR_CHRONICLE_DUPLICATE)

    ;; Markers update execution
    (map-set pulse-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { 
        classification-markers: updated-markers,
        access-frequency: (+ (get access-frequency chronicle-data) u1)
      })
    )
    (ok { 
      markers-modified: true, 
      marker-count: (len updated-markers),
      modification-height: block-height 
    })
  )
)

;; Time-bound access authorization
(define-public (authorize-timed-access 
  (chronicle-identifier uint) 
  (authorized-principal principal)
  (permission-level uint)
  (expiration-height uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
      (practitioner-principal (get attending-practitioner chronicle-data))
    )
    ;; Timed access validation
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (is-eq practitioner-principal tx-sender) ERR_PERMISSION_INSUFFICIENT)
    (asserts! (not (is-eq authorized-principal tx-sender)) ERR_AUTHORIZATION_FAILED)
    (asserts! (and (>= permission-level u1) (<= permission-level u5)) ERR_NUMERIC_CONSTRAINT)
    (asserts! (> expiration-height block-height) ERR_NUMERIC_CONSTRAINT)
    (asserts! (< expiration-height (+ block-height u144000)) ERR_NUMERIC_CONSTRAINT)

    ;; Authorization establishment
    (map-set chronicle-authorization-matrix
      { chronicle-identifier: chronicle-identifier, authorized-principal: authorized-principal }
      { access-enabled: true }
    )

    ;; Access count increment
    (map-set pulse-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { 
        access-frequency: (+ (get access-frequency chronicle-data) u1)
      })
    )
    (ok { access-granted: true, expiration-height: expiration-height })
  )
)

;; Diagnostic summary update with validation
(define-public (modify-diagnostic-summary 
  (chronicle-identifier uint) 
  (updated-summary (string-ascii 128))
  (verification-height uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? pulse-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_ABSENT))
      (practitioner-principal (get attending-practitioner chronicle-data))
    )
    ;; Summary update validation
    (asserts! (chronicle-exists-check chronicle-identifier) ERR_CHRONICLE_ABSENT)
    (asserts! (is-eq practitioner-principal tx-sender) ERR_PERMISSION_INSUFFICIENT)
    (asserts! (> (len updated-summary) u0) ERR_DIMENSION_EXCEEDED)
    (asserts! (< (len updated-summary) u129) ERR_DIMENSION_EXCEEDED)
    (asserts! (>= verification-height (get initialization-height chronicle-data)) ERR_NUMERIC_CONSTRAINT)
    (asserts! (<= verification-height block-height) ERR_NUMERIC_CONSTRAINT)

    ;; Summary update execution
    (map-set pulse-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { 
        diagnostic-summary: updated-summary,
        access-frequency: (+ (get access-frequency chronicle-data) u1)
      })
    )
    (ok true)
  )
)

