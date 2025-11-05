(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-status (err u104))

(define-map response-firms principal
  {
    firm-name: (string-ascii 100),
    specialization: (string-ascii 100),
    active: bool,
    incidents-handled: uint
  }
)

(define-map security-incidents uint
  {
    bank: principal,
    response-firm: principal,
    threat-type: (string-ascii 100),
    severity-level: uint,
    status: (string-ascii 20),
    detection-block: uint
  }
)

(define-map forensic-investigations uint
  {
    incident-id: uint,
    investigator: principal,
    findings: (string-ascii 200),
    completed: bool,
    investigation-block: uint
  }
)

(define-map recovery-plans uint
  {
    incident-id: uint,
    response-firm: principal,
    recovery-steps: (string-ascii 200),
    implemented: bool,
    plan-block: uint
  }
)

(define-data-var incident-nonce uint u0)
(define-data-var investigation-nonce uint u0)
(define-data-var recovery-nonce uint u0)

(define-read-only (get-firm (firm principal))
  (map-get? response-firms firm)
)

(define-read-only (get-incident (incident-id uint))
  (map-get? security-incidents incident-id)
)

(define-read-only (get-investigation (investigation-id uint))
  (map-get? forensic-investigations investigation-id)
)

(define-read-only (get-recovery-plan (plan-id uint))
  (map-get? recovery-plans plan-id)
)

(define-public (register-firm (firm-name (string-ascii 100)) (specialization (string-ascii 100)))
  (let ((firm tx-sender))
    (asserts! (is-none (map-get? response-firms firm)) err-already-exists)
    (ok (map-set response-firms firm
      {
        firm-name: firm-name,
        specialization: specialization,
        active: true,
        incidents-handled: u0
      }
    ))
  )
)

(define-public (report-incident (response-firm principal) (threat-type (string-ascii 100)) (severity-level uint))
  (let
    (
      (bank tx-sender)
      (incident-id (+ (var-get incident-nonce) u1))
      (firm-data (unwrap! (map-get? response-firms response-firm) err-not-found))
    )
    (asserts! (get active firm-data) err-unauthorized)
    (map-set security-incidents incident-id
      {
        bank: bank,
        response-firm: response-firm,
        threat-type: threat-type,
        severity-level: severity-level,
        status: "detected",
        detection-block: stacks-block-height
      }
    )
    (var-set incident-nonce incident-id)
    (ok incident-id)
  )
)

(define-public (conduct-investigation (incident-id uint) (findings (string-ascii 200)))
  (let
    (
      (incident (unwrap! (map-get? security-incidents incident-id) err-not-found))
      (investigation-id (+ (var-get investigation-nonce) u1))
    )
    (asserts! (is-eq tx-sender (get response-firm incident)) err-unauthorized)
    (map-set forensic-investigations investigation-id
      {
        incident-id: incident-id,
        investigator: tx-sender,
        findings: findings,
        completed: true,
        investigation-block: stacks-block-height
      }
    )
    (map-set security-incidents incident-id
      (merge incident { status: "investigating" })
    )
    (var-set investigation-nonce investigation-id)
    (ok investigation-id)
  )
)

(define-public (create-recovery-plan (incident-id uint) (recovery-steps (string-ascii 200)))
  (let
    (
      (incident (unwrap! (map-get? security-incidents incident-id) err-not-found))
      (plan-id (+ (var-get recovery-nonce) u1))
    )
    (asserts! (is-eq tx-sender (get response-firm incident)) err-unauthorized)
    (map-set recovery-plans plan-id
      {
        incident-id: incident-id,
        response-firm: tx-sender,
        recovery-steps: recovery-steps,
        implemented: false,
        plan-block: stacks-block-height
      }
    )
    (var-set recovery-nonce plan-id)
    (ok plan-id)
  )
)

(define-public (implement-recovery (plan-id uint))
  (let
    (
      (plan (unwrap! (map-get? recovery-plans plan-id) err-not-found))
      (incident (unwrap! (map-get? security-incidents (get incident-id plan)) err-not-found))
      (firm-data (unwrap! (map-get? response-firms (get response-firm plan)) err-not-found))
    )
    (asserts! (is-eq tx-sender (get response-firm plan)) err-unauthorized)
    (map-set recovery-plans plan-id
      (merge plan { implemented: true })
    )
    (map-set security-incidents (get incident-id plan)
      (merge incident { status: "resolved" })
    )
    (ok (map-set response-firms (get response-firm plan)
      (merge firm-data {
        incidents-handled: (+ (get incidents-handled firm-data) u1)
      })
    ))
  )
)

