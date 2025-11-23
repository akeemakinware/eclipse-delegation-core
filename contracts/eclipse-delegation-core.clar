;; Eclipse-Delegation-Core - Celestial authority transfer system

;; Manages digital resource allocation and access control mechanisms

;; System-level error constants for operation failures
(define-constant STATUS_RESOURCE_NOT_FOUND (err u301))
(define-constant STATUS_RESOURCE_DUPLICATE (err u302))
(define-constant STATUS_DESCRIPTOR_INVALID (err u303))
(define-constant STATUS_METRIC_OUT_OF_RANGE (err u304))
(define-constant STATUS_UNAUTHORIZED_ACTION (err u305))
(define-constant STATUS_COORDINATE_MALFORMED (err u306))
(define-constant STATUS_TRANSACTION_BLOCKED (err u307))
(define-constant STATUS_PERMISSION_ABSENT (err u308))
(define-constant STATUS_VALIDATION_ERROR (err u309))
(define-constant STATUS_PRINCIPAL_INVALID (err u310))
(define-constant STATUS_MONITOR_EXISTS (err u311))
(define-constant STATUS_MONITOR_NOT_FOUND (err u312))

;; Primary administrative principal
(define-constant PROTOCOL_ADMINISTRATOR tx-sender)

;; Incremental identifier for resource tracking
(define-data-var resource-identifier-sequence uint u0)

;; Data structure for resource records
(define-map resource-registry
  { resource-id: uint }
  {
    descriptor-label: (string-ascii 64),
    custodian-principal: principal,
    magnitude-metric: uint,
    inception-height: uint,
    spatial-coordinate: (string-ascii 32),
    metadata-description: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Access permission mapping structure
(define-map permission-registry
  { resource-id: uint, requester-principal: principal }
  { 
    permission-status: bool,
    authorizer-principal: principal,
    authorization-height: uint
  }
)

;; Monitoring subscription registry
(define-map monitoring-registry
  { monitor-principal: principal, target-resource: uint }
  {
    monitor-inception: uint,
    monitor-last-update: uint
  }
)

;; Validates individual classification label format
(define-private (validate-label-format (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validates entire classification label collection
(define-private (validate-label-set (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter validate-label-format labels)) (len labels))
  )
)

;; Checks resource existence in registry
(define-private (resource-exists-check (id uint))
  (is-some (map-get? resource-registry { resource-id: id }))
)

;; Validates custodian authority for resource
(define-private (custodian-authority-check (id uint) (principal-addr principal))
  (match (map-get? resource-registry { resource-id: id })
    resource-data (is-eq (get custodian-principal resource-data) principal-addr)
    false
  )
)

;; Validates principal address format
(define-private (principal-validity-check (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

;; Verifies active permission status
(define-private (permission-active-check (id uint) (principal-addr principal))
  (match (map-get? permission-registry { resource-id: id, requester-principal: principal-addr })
    permission-data (get permission-status permission-data)
    false
  )
)

;; Checks monitoring subscription existence
(define-private (monitoring-active-check (id uint) (principal-addr principal))
  (is-some (map-get? monitoring-registry { monitor-principal: principal-addr, target-resource: id }))
)

;; Public read function for permission verification
(define-read-only (query-permission-status (id uint) (principal-addr principal))
  (ok (permission-active-check id principal-addr))
)

;; Creates new resource entry in registry
(define-public (register-new-resource (label (string-ascii 64)) (metric uint) (coordinate (string-ascii 32)) 
                                      (description (string-ascii 128)) (labels (list 10 (string-ascii 32))))
  (let
    (
      (next-identifier (+ (var-get resource-identifier-sequence) u1))
    )
    (asserts! (> (len label) u0) STATUS_DESCRIPTOR_INVALID)
    (asserts! (< (len label) u65) STATUS_DESCRIPTOR_INVALID)
    (asserts! (> metric u0) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (< metric u1000000000) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (> (len coordinate) u0) STATUS_COORDINATE_MALFORMED)
    (asserts! (< (len coordinate) u33) STATUS_COORDINATE_MALFORMED)
    (asserts! (> (len description) u0) STATUS_DESCRIPTOR_INVALID)
    (asserts! (< (len description) u129) STATUS_DESCRIPTOR_INVALID)
    (asserts! (validate-label-set labels) STATUS_DESCRIPTOR_INVALID)

    (map-insert resource-registry
      { resource-id: next-identifier }
      {
        descriptor-label: label,
        custodian-principal: tx-sender,
        magnitude-metric: metric,
        inception-height: block-height,
        spatial-coordinate: coordinate,
        metadata-description: description,
        classification-labels: labels
      }
    )
    (map-insert permission-registry
      { resource-id: next-identifier, requester-principal: tx-sender }
      { 
        permission-status: true,
        authorizer-principal: tx-sender,
        authorization-height: block-height
      }
    )
    (var-set resource-identifier-sequence next-identifier)
    (ok next-identifier)
  )
)

;; Updates existing resource metadata
(define-public (update-resource-metadata (id uint) (new-label (string-ascii 64)) (new-metric uint) 
                                         (new-coordinate (string-ascii 32)) (new-description (string-ascii 128)) 
                                         (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (is-eq (get custodian-principal resource-data) tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (> (len new-label) u0) STATUS_DESCRIPTOR_INVALID)
    (asserts! (< (len new-label) u65) STATUS_DESCRIPTOR_INVALID)
    (asserts! (> new-metric u0) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (< new-metric u1000000000) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (> (len new-coordinate) u0) STATUS_COORDINATE_MALFORMED)
    (asserts! (< (len new-coordinate) u33) STATUS_COORDINATE_MALFORMED)
    (asserts! (> (len new-description) u0) STATUS_DESCRIPTOR_INVALID)
    (asserts! (< (len new-description) u129) STATUS_DESCRIPTOR_INVALID)
    (asserts! (validate-label-set new-labels) STATUS_DESCRIPTOR_INVALID)

    (map-set resource-registry
      { resource-id: id }
      (merge resource-data { 
        descriptor-label: new-label, 
        magnitude-metric: new-metric, 
        spatial-coordinate: new-coordinate, 
        metadata-description: new-description, 
        classification-labels: new-labels 
      })
    )
    (ok true)
  )
)

;; Transfers custodian authority to new principal
(define-public (transfer-custodian-authority (id uint) (new-custodian principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (custodian-authority-check id tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq new-custodian tx-sender)) STATUS_VALIDATION_ERROR)
    (asserts! (principal-validity-check new-custodian) STATUS_PRINCIPAL_INVALID)

    (map-set resource-registry
      { resource-id: id }
      (merge resource-data { custodian-principal: new-custodian })
    )
    (map-set permission-registry
      { resource-id: id, requester-principal: new-custodian }
      {
        permission-status: true,
        authorizer-principal: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Grants access permission to specified principal
(define-public (grant-access-permission (id uint) (recipient principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (custodian-authority-check id tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient tx-sender)) STATUS_VALIDATION_ERROR)

    (map-set permission-registry
      { resource-id: id, requester-principal: recipient }
      { 
        permission-status: true,
        authorizer-principal: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Revokes access permission from specified principal
(define-public (revoke-access-permission (id uint) (target principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: id }) STATUS_RESOURCE_NOT_FOUND))
      (permission-data (unwrap! (map-get? permission-registry { resource-id: id, requester-principal: target }) STATUS_UNAUTHORIZED_ACTION))
    )
    (asserts! (resource-exists-check id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (custodian-authority-check id tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq target tx-sender)) STATUS_VALIDATION_ERROR)

    (map-delete permission-registry { resource-id: id, requester-principal: target })
    (if (monitoring-active-check id target)
      (map-delete monitoring-registry { monitor-principal: target, target-resource: id })
      true
    )
    (ok true)
  )
)

;; Establishes monitoring subscription for resource
(define-public (establish-monitoring-subscription (id uint))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (permission-active-check id tx-sender) STATUS_PERMISSION_ABSENT)
    (asserts! (not (monitoring-active-check id tx-sender)) STATUS_MONITOR_EXISTS)

    (map-insert monitoring-registry
      { monitor-principal: tx-sender, target-resource: id }
      {
        monitor-inception: block-height,
        monitor-last-update: block-height
      }
    )
    (ok true)
  )
)

;; Performs comprehensive resource validation
(define-public (validate-resource-integrity (id uint))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: id }) STATUS_RESOURCE_NOT_FOUND))
      (custodian-permission (map-get? permission-registry { resource-id: id, requester-principal: (get custodian-principal resource-data) }))
    )
    (asserts! (resource-exists-check id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (custodian-authority-check id tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (is-some custodian-permission) STATUS_PERMISSION_ABSENT)
    (asserts! (and (> (len (get descriptor-label resource-data)) u0) (< (len (get descriptor-label resource-data)) u65)) STATUS_DESCRIPTOR_INVALID)
    (asserts! (and (> (get magnitude-metric resource-data) u0) (< (get magnitude-metric resource-data) u1000000000)) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (and (> (len (get spatial-coordinate resource-data)) u0) (< (len (get spatial-coordinate resource-data)) u33)) STATUS_COORDINATE_MALFORMED)
    (asserts! (and (> (len (get metadata-description resource-data)) u0) (< (len (get metadata-description resource-data)) u129)) STATUS_DESCRIPTOR_INVALID)
    (asserts! (validate-label-set (get classification-labels resource-data)) STATUS_DESCRIPTOR_INVALID)
    (ok true)
  )
)

;; Executes challenge-response authentication protocol
(define-public (execute-authentication-protocol (id uint) (challenge-value uint) (operation-identifier (string-ascii 32)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: id }) STATUS_RESOURCE_NOT_FOUND))
      (permission-data (unwrap! (map-get? permission-registry { resource-id: id, requester-principal: tx-sender }) STATUS_PERMISSION_ABSENT))
      (computed-response (+ id block-height (get magnitude-metric resource-data)))
    )
    (asserts! (resource-exists-check id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (permission-active-check id tx-sender) STATUS_PERMISSION_ABSENT)
    (asserts! (> (len operation-identifier) u0) STATUS_DESCRIPTOR_INVALID)
    (asserts! (< (len operation-identifier) u33) STATUS_DESCRIPTOR_INVALID)
    (asserts! (> challenge-value u0) STATUS_VALIDATION_ERROR)
    (asserts! (is-eq (mod computed-response u1000) (mod challenge-value u1000)) STATUS_VALIDATION_ERROR)

    (map-set permission-registry
      { resource-id: id, requester-principal: tx-sender }
      (merge permission-data { authorization-height: block-height })
    )
    (ok computed-response)
  )
)

;; Records operational activity for audit trail
(define-public (record-operational-activity (id uint) (operation-category (string-ascii 32)) (operation-payload (string-ascii 96)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (permission-active-check id tx-sender) STATUS_PERMISSION_ABSENT)
    (asserts! (> (len operation-category) u0) STATUS_DESCRIPTOR_INVALID)
    (asserts! (< (len operation-category) u33) STATUS_DESCRIPTOR_INVALID)
    (asserts! (> (len operation-payload) u0) STATUS_DESCRIPTOR_INVALID)
    (asserts! (< (len operation-payload) u97) STATUS_DESCRIPTOR_INVALID)

    (map-set permission-registry
      { resource-id: id, requester-principal: tx-sender }
      { 
        permission-status: true,
        authorizer-principal: tx-sender,
        authorization-height: block-height
      }
    )
    (ok block-height)
  )
)

;; Administrative override for custodian transfer
(define-public (administrative-custodian-override (id uint) (successor-custodian principal) (override-rationale (string-ascii 64)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMINISTRATOR) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (resource-exists-check id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (principal-validity-check successor-custodian) STATUS_PRINCIPAL_INVALID)
    (asserts! (> (len override-rationale) u0) STATUS_DESCRIPTOR_INVALID)
    (asserts! (< (len override-rationale) u65) STATUS_DESCRIPTOR_INVALID)
    (asserts! (not (is-eq successor-custodian (get custodian-principal resource-data))) STATUS_VALIDATION_ERROR)

    (map-set resource-registry
      { resource-id: id }
      (merge resource-data { custodian-principal: successor-custodian })
    )
    (map-set permission-registry
      { resource-id: id, requester-principal: successor-custodian }
      {
        permission-status: true,
        authorizer-principal: PROTOCOL_ADMINISTRATOR,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

