;; GuardAI - Blockchain Fraud Detection Engine
;; A sophisticated DeFi exploit detection and prevention system

;; Constants and Error Codes
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-INVALID-AMOUNT (err u101))
(define-constant ERR-ALREADY-BLACKLISTED (err u102))
(define-constant ERR-NOT-BLACKLISTED (err u103))
(define-constant ERR-INSUFFICIENT-REPUTATION (err u104))
(define-constant ERR-INVALID-RISK-SCORE (err u105))
(define-constant ERR-TRANSACTION-FROZEN (err u106))
(define-constant ERR-INVALID-PARAMETERS (err u107))

;; Risk thresholds
(define-constant RISK-LOW u30)
(define-constant RISK-MEDIUM u70)
(define-constant RISK-HIGH u100)
(define-constant MAX-TRANSACTION-AMOUNT u10000000000) ;; 10,000 STX in microSTX
(define-constant MAX-TRANSACTIONS-PER-BLOCK u10)
(define-constant MIN-REPUTATION-TO-REPORT u50)

;; Contract deployer as initial admin
(define-constant CONTRACT-OWNER tx-sender)

;; Data Variables
(define-data-var admin-address principal CONTRACT-OWNER)
(define-data-var emergency-mode bool false)
(define-data-var total-fraud-reports uint u0)
(define-data-var system-active bool true)

;; Data Maps
;; Address risk profiles with comprehensive tracking
(define-map address-risk-profiles
  principal
  {
    risk-score: uint,
    transaction-count: uint,
    total-volume: uint,
    last-activity: uint,
    fraud-reports: uint,
    reputation-score: uint,
    is-verified: bool,
    creation-block: uint
  }
)

;; Transaction history for pattern analysis
(define-map transaction-history
  {address: principal, block-height: uint}
  {
    amount: uint,
    transaction-type: (string-ascii 50),
    risk-flags: (list 5 (string-ascii 30)),
    timestamp: uint
  }
)

;; Blacklisted addresses with detailed information
(define-map blacklisted-addresses
  principal
  {
    blacklisted-at: uint,
    blacklisted-by: principal,
    reason: (string-ascii 200),
    severity: uint,
    is-permanent: bool
  }
)

;; Fraud reports from community
(define-map fraud-reports
  uint
  {
    reporter: principal,
    reported-address: principal,
    report-type: (string-ascii 100),
    description: (string-ascii 500),
    evidence-score: uint,
    verified: bool,
    report-time: uint
  }
)

;; Administrative roles and permissions
(define-map admin-permissions
  principal
  {
    can-blacklist: bool,
    can-modify-risk: bool,
    can-emergency-stop: bool,
    permission-level: uint
  }
)

;; Frozen transactions awaiting review
(define-map frozen-transactions
  {tx-hash: (buff 32), block-height: uint}
  {
    from-address: principal,
    amount: uint,
    freeze-reason: (string-ascii 200),
    frozen-at: uint,
    review-required: bool
  }
)

;; Alert system for monitoring
(define-map security-alerts
  uint
  {
    alert-type: (string-ascii 100),
    target-address: principal,
    severity: uint,
    message: (string-ascii 300),
    triggered-at: uint,
    resolved: bool
  }
)

;; Public read-only functions

;; Get comprehensive risk assessment for an address
(define-read-only (get-risk-assessment (address principal))
  (let ((profile (default-to 
                   {risk-score: u0, transaction-count: u0, total-volume: u0, 
                    last-activity: u0, fraud-reports: u0, reputation-score: u50,
                    is-verified: false, creation-block: stacks-block-height}
                   (map-get? address-risk-profiles address))))
    {
      risk-score: (get risk-score profile),
      risk-level: (calculate-risk-level (get risk-score profile)),
      transaction-count: (get transaction-count profile),
      total-volume: (get total-volume profile),
      reputation: (get reputation-score profile),
      is-blacklisted: (is-some (map-get? blacklisted-addresses address)),
      last-activity: (get last-activity profile)
    }
  )
)

;; Check if address is blacklisted
(define-read-only (is-blacklisted (address principal))
  (is-some (map-get? blacklisted-addresses address))
)

;; Get blacklist details
(define-read-only (get-blacklist-info (address principal))
  (map-get? blacklisted-addresses address)
)

;; Get current risk score
(define-read-only (get-risk-score (address principal))
  (default-to u0 
    (get risk-score (map-get? address-risk-profiles address))
  )
)

;; Calculate risk level from score
(define-read-only (calculate-risk-level (score uint))
  (if (<= score RISK-LOW)
    "LOW"
    (if (<= score RISK-MEDIUM)
      "MEDIUM"
      "HIGH"
    )
  )
)

;; Check system status
(define-read-only (get-system-status)
  {
    active: (var-get system-active),
    emergency-mode: (var-get emergency-mode),
    total-reports: (var-get total-fraud-reports),
    admin: (var-get admin-address)
  }
)

;; Get fraud report details
(define-read-only (get-fraud-report (report-id uint))
  (map-get? fraud-reports report-id)
)

;; Private helper functions

;; Check if caller is admin
(define-private (is-admin (caller principal))
  (or (is-eq caller (var-get admin-address))
      (is-eq caller CONTRACT-OWNER))
)

;; Check admin permissions
(define-private (has-permission (caller principal) (permission (string-ascii 20)))
  (if (is-admin caller)
    true
    (let ((perms (map-get? admin-permissions caller)))
      (if (is-some perms)
        (if (is-eq permission "blacklist")
          (get can-blacklist (unwrap-panic perms))
          (if (is-eq permission "modify-risk")
            (get can-modify-risk (unwrap-panic perms))
            (if (is-eq permission "emergency")
              (get can-emergency-stop (unwrap-panic perms))
              false
            )
          )
        )
        false
      )
    )
  )
)

;; Calculate fraud risk based on multiple factors
(define-private (calculate-fraud-risk (address principal) (amount uint))
  (let ((profile (default-to 
                   {risk-score: u0, transaction-count: u0, total-volume: u0, 
                    last-activity: u0, fraud-reports: u0, reputation-score: u50,
                    is-verified: false, creation-block: stacks-block-height}
                   (map-get? address-risk-profiles address)))
        (volume-risk (calculate-volume-risk amount))
        (frequency-risk (calculate-frequency-risk address))
        (history-risk (calculate-history-risk address))
        (reputation-modifier (calculate-reputation-modifier (get reputation-score profile))))
    
    (let ((base-risk (+ (+ volume-risk frequency-risk) history-risk))
          (adjusted-risk (if (> reputation-modifier u0)
                           (- base-risk reputation-modifier)
                           (+ base-risk (- u0 reputation-modifier)))))
      (if (> adjusted-risk u100) u100 adjusted-risk)
    )
  )
)

;; Calculate risk based on transaction volume
(define-private (calculate-volume-risk (amount uint))
  (if (> amount MAX-TRANSACTION-AMOUNT)
    u50
    (if (> amount (/ MAX-TRANSACTION-AMOUNT u10))
      u25
      u5
    )
  )
)

;; Calculate risk based on transaction frequency
(define-private (calculate-frequency-risk (address principal))
  (let ((current-block stacks-block-height)
        (recent-count (count-recent-transactions address current-block)))
    (if (> recent-count MAX-TRANSACTIONS-PER-BLOCK)
      u40
      (if (> recent-count (/ MAX-TRANSACTIONS-PER-BLOCK u2))
        u20
        u0
      )
    )
  )
)

;; Calculate risk based on historical behavior
(define-private (calculate-history-risk (address principal))
  (let ((profile (map-get? address-risk-profiles address)))
    (if (is-some profile)
      (let ((reports-count (get fraud-reports (unwrap-panic profile)))
            (is-new (< (get creation-block (unwrap-panic profile)) (- stacks-block-height u1000))))
        (+ (* reports-count u10)
           (if is-new u15 u0))
      )
      u20 ;; New address penalty
    )
  )
)

;; Calculate reputation modifier
(define-private (calculate-reputation-modifier (reputation uint))
  (if (> reputation u80)
    u15
    (if (< reputation u30)
      u0  ;; Actually adds risk
      u5
    )
  )
)

;; Count recent transactions for frequency analysis
(define-private (count-recent-transactions (address principal) (current-block uint))
  ;; Simplified implementation - in real scenario would iterate through recent blocks
  (let ((profile (map-get? address-risk-profiles address)))
    (if (and (is-some profile) 
             (> (get last-activity (unwrap-panic profile)) (- current-block u10)))
      (get transaction-count (unwrap-panic profile))
      u0
    )
  )
)

;; Generate security alert
(define-private (create-security-alert (alert-type (string-ascii 100)) 
                                       (target principal) 
                                       (severity uint) 
                                       (message (string-ascii 300)))
  (let ((alert-id (+ (var-get total-fraud-reports) u1000)))
    (map-set security-alerts alert-id
      {
        alert-type: alert-type,
        target-address: target,
        severity: severity,
        message: message,
        triggered-at: stacks-block-height,
        resolved: false
      }
    )
    alert-id
  )
)

;; Public functions

;; Core fraud detection analysis
(define-public (analyze-transaction (address principal) (amount uint))
  (begin
    (asserts! (var-get system-active) (err u108))
    (asserts! (> amount u0) ERR-INVALID-AMOUNT)
    
    (let ((risk-score (calculate-fraud-risk address amount))
          (is-suspicious (> risk-score RISK-MEDIUM))
          (current-profile (default-to 
                             {risk-score: u0, transaction-count: u0, total-volume: u0, 
                              last-activity: u0, fraud-reports: u0, reputation-score: u50,
                              is-verified: false, creation-block: stacks-block-height}
                             (map-get? address-risk-profiles address))))
      
      ;; Update address profile
      (map-set address-risk-profiles address
        (merge current-profile
          {
            risk-score: risk-score,
            transaction-count: (+ (get transaction-count current-profile) u1),
            total-volume: (+ (get total-volume current-profile) amount),
            last-activity: stacks-block-height
          }
        )
      )
      
      ;; Record transaction history
      (map-set transaction-history {address: address, block-height: stacks-block-height}
        {
          amount: amount,
          transaction-type: "ANALYSIS",
          risk-flags: (if is-suspicious 
                        (list "HIGH_RISK" "SUSPICIOUS_PATTERN") 
                        (list "NORMAL")),
          timestamp: stacks-block-height
        }
      )
      
      ;; Create alert if high risk
      (if (> risk-score RISK-HIGH)
        (create-security-alert "HIGH_RISK_TRANSACTION" 
                               address 
                               u9 
                               "Transaction flagged for potential fraud")
        u0
      )
      
      (ok {
        risk-score: risk-score,
        risk-level: (calculate-risk-level risk-score),
        action-required: is-suspicious,
        analysis-complete: true
      })
    )
  )
)

;; Report suspected fraud
(define-public (report-fraud (reported-address principal) 
                           (evidence-score uint) 
                           (description (string-ascii 500)))
  (let ((reporter tx-sender)
        (reporter-reputation (default-to u50 
                               (get reputation-score 
                                 (map-get? address-risk-profiles reporter))))
        (report-id (+ (var-get total-fraud-reports) u1)))
    
    (asserts! (>= reporter-reputation MIN-REPUTATION-TO-REPORT) 
              ERR-INSUFFICIENT-REPUTATION)
    (asserts! (<= evidence-score u100) ERR-INVALID-PARAMETERS)
    
    ;; Record fraud report
    (map-set fraud-reports report-id
      {
        reporter: reporter,
        reported-address: reported-address,
        report-type: "COMMUNITY_REPORT",
        description: description,
        evidence-score: evidence-score,
        verified: false,
        report-time: stacks-block-height
      }
    )
    
    ;; Update reported address risk
    (let ((current-profile (default-to 
                             {risk-score: u0, transaction-count: u0, total-volume: u0, 
                              last-activity: u0, fraud-reports: u0, reputation-score: u50,
                              is-verified: false, creation-block: stacks-block-height}
                             (map-get? address-risk-profiles reported-address))))
      (map-set address-risk-profiles reported-address
        (merge current-profile
          {
            fraud-reports: (+ (get fraud-reports current-profile) u1),
            risk-score: (if (> (+ (get risk-score current-profile) u20) u100) u100 (+ (get risk-score current-profile) u20))
          }
        )
      )
    )
    
    ;; Update total reports
    (var-set total-fraud-reports report-id)
    
    (ok report-id)
  )
)

;; Administrative blacklisting
(define-public (admin-blacklist (address principal) 
                               (reason (string-ascii 200)) 
                               (severity uint) 
                               (is-permanent bool))
  (begin
    (asserts! (has-permission tx-sender "blacklist") ERR-NOT-AUTHORIZED)
    (asserts! (not (is-blacklisted address)) ERR-ALREADY-BLACKLISTED)
    (asserts! (<= severity u10) ERR-INVALID-PARAMETERS)
    
    (map-set blacklisted-addresses address
      {
        blacklisted-at: stacks-block-height,
        blacklisted-by: tx-sender,
        reason: reason,
        severity: severity,
        is-permanent: is-permanent
      }
    )
    
    ;; Create high-severity alert
    (create-security-alert "ADDRESS_BLACKLISTED" 
                           address 
                           u10 
                           "Address added to blacklist by administrator")
    
    (ok true)
  )
)

;; Remove from blacklist
(define-public (remove-from-blacklist (address principal))
  (begin
    (asserts! (is-admin tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-blacklisted address) ERR-NOT-BLACKLISTED)
    
    (map-delete blacklisted-addresses address)
    (ok true)
  )
)

;; Emergency system shutdown
(define-public (emergency-stop)
  (begin
    (asserts! (has-permission tx-sender "emergency") ERR-NOT-AUTHORIZED)
    (var-set emergency-mode true)
    (var-set system-active false)
    
    (create-security-alert "EMERGENCY_STOP" 
                           tx-sender 
                           u10 
                           "System emergency stop activated")
    
    (ok true)
  )
)

;; Restart system after emergency
(define-public (restart-system)
  (begin
    (asserts! (is-admin tx-sender) ERR-NOT-AUTHORIZED)
    (var-set emergency-mode false)
    (var-set system-active true)
    
    (ok true)
  )
)

;; Update admin permissions
(define-public (set-admin-permissions (admin principal) 
                                     (can-blacklist bool) 
                                     (can-modify-risk bool) 
                                     (can-emergency-stop bool) 
                                     (permission-level uint))
  (begin
    (asserts! (is-admin tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (<= permission-level u10) ERR-INVALID-PARAMETERS)
    
    (map-set admin-permissions admin
      {
        can-blacklist: can-blacklist,
        can-modify-risk: can-modify-risk,
        can-emergency-stop: can-emergency-stop,
        permission-level: permission-level
      }
    )
    
    (ok true)
  )
)

;; Manual risk score adjustment
(define-public (adjust-risk-score (address principal) (new-score uint))
  (begin
    (asserts! (has-permission tx-sender "modify-risk") ERR-NOT-AUTHORIZED)
    (asserts! (<= new-score u100) ERR-INVALID-RISK-SCORE)
    
    (let ((current-profile (default-to 
                             {risk-score: u0, transaction-count: u0, total-volume: u0, 
                              last-activity: u0, fraud-reports: u0, reputation-score: u50,
                              is-verified: false, creation-block: stacks-block-height}
                             (map-get? address-risk-profiles address))))
      (map-set address-risk-profiles address
        (merge current-profile {risk-score: new-score})
      )
    )
    
    (ok true)
  )
)

;; Initialize contract (called once after deployment)
(define-public (initialize-contract)
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    
    ;; Set up initial admin permissions
    (map-set admin-permissions CONTRACT-OWNER
      {
        can-blacklist: true,
        can-modify-risk: true,
        can-emergency-stop: true,
        permission-level: u10
      }
    )
    
    (ok true)
  )
)

