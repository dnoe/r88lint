// Package isocodes provides the ISO 20022 ExternalStatusReason1Code and
// payment/group status code dictionary with categories, severities, and remediation advice.
package isocodes

import (
	"sort"
	"strings"
)

// CodeInfo describes an ISO 20022 ExternalStatusReason1Code or status code.
type CodeInfo struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	Category    string `json:"category"` // account | amount | agent | regulatory | format | duplicate | mandate | authorization | technical | status
	Severity    string `json:"severity"` // hard_reject | soft_retry | pending | accepted
	Description string `json:"description"`
	Remediation string `json:"remediation"`
}

// StatusInfo describes an ISO 20022 ExternalPaymentTransactionStatus1Code / GroupStatus1Code.
type StatusInfo struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

var statusCatalog = map[string]StatusInfo{
	"ACCP": {Code: "ACCP", Name: "AcceptedCustomerProfile", Severity: "accepted", Description: "Preceding check of technical validation was successful; customer profile check was also successful."},
	"ACSC": {Code: "ACSC", Name: "AcceptedSettlementCompleted", Severity: "accepted", Description: "Settlement on the debtor's account has been completed (final settlement)."},
	"ACSP": {Code: "ACSP", Name: "AcceptedSettlementInProcess", Severity: "accepted", Description: "All preceding checks passed and payment instruction is accepted for settlement."},
	"ACTC": {Code: "ACTC", Name: "AcceptedTechnicalValidation", Severity: "accepted", Description: "Authentication and syntactical and semantical validation are successful."},
	"ACWC": {Code: "ACWC", Name: "AcceptedWithChange", Severity: "accepted", Description: "Instruction is accepted but a change will be made, such as date or remittance not sent."},
	"ACWP": {Code: "ACWP", Name: "AcceptedWithoutPosting", Severity: "accepted", Description: "Payment instruction included in the credit transfer is accepted without being posted to the creditor customer's account."},
	"PART": {Code: "PART", Name: "PartiallyAccepted", Severity: "pending", Description: "A number of transactions have been accepted, whereas another number of transactions have not yet achieved 'accepted' status."},
	"PDNG": {Code: "PDNG", Name: "Pending", Severity: "pending", Description: "Payment initiation or individual transaction included in the payment initiation is pending further processing."},
	"RCVD": {Code: "RCVD", Name: "Received", Severity: "pending", Description: "Payment initiation has been received by the receiving agent."},
	"RJCT": {Code: "RJCT", Name: "Rejected", Severity: "hard_reject", Description: "Payment initiation or individual transaction has been rejected."},
	"CANC": {Code: "CANC", Name: "Cancelled", Severity: "hard_reject", Description: "Payment initiation has been cancelled before execution."},
}

var reasonCatalog = []CodeInfo{
	{Code: "AC01", Name: "IncorrectAccountNumber", Category: "account", Severity: "hard_reject", Description: "Account number (IBAN/BBAN) is invalid or does not exist at the receiving bank.", Remediation: "Verify the beneficiary IBAN/account number (Mod-97 check) with the counterparty and reissue."},
	{Code: "AC02", Name: "InvalidDebtorAccountNumber", Category: "account", Severity: "hard_reject", Description: "Debtor account number specified is invalid or missing.", Remediation: "Check <DbtrAcct><Id> in pain.001 and ensure it matches your active bank-registered IBAN/account."},
	{Code: "AC03", Name: "InvalidCreditorAccountNumber", Category: "account", Severity: "hard_reject", Description: "Creditor account number specified is invalid or malformed.", Remediation: "Validate <CdtrAcct><Id> format and check digits before resubmitting."},
	{Code: "AC04", Name: "ClosedAccountNumber", Category: "account", Severity: "hard_reject", Description: "Account number specified has been closed on the bank of account's books.", Remediation: "Contact the beneficiary or debtor for updated active banking details; do not retry the closed account."},
	{Code: "AC05", Name: "ClosedDebtorAccountNumber", Category: "account", Severity: "hard_reject", Description: "Debtor account number has been closed.", Remediation: "Switch <DbtrAcct> to an active funding account and re-initiate."},
	{Code: "AC06", Name: "BlockedAccount", Category: "account", Severity: "hard_reject", Description: "Account specified is blocked, prohibiting posting of transactions against it.", Remediation: "Confirm account freeze/block status with the bank or request an alternate settlement account."},
	{Code: "AC07", Name: "ClosedCreditorAccountNumber", Category: "account", Severity: "hard_reject", Description: "Creditor account number has been closed.", Remediation: "Obtain new bank details from the supplier/payee and update your vendor master record."},
	{Code: "AC13", Name: "InvalidDebtorAccountType", Category: "account", Severity: "hard_reject", Description: "Debtor account type is missing or invalid for this payment scheme.", Remediation: "Ensure <DbtrAcct><Tp> matches a valid checking/current account for the selected payment rail."},
	{Code: "AC14", Name: "InvalidCreditorAccountType", Category: "account", Severity: "hard_reject", Description: "Creditor account type is missing or invalid.", Remediation: "Verify creditor account type supports incoming credit transfers/direct debits."},
	{Code: "AG01", Name: "TransactionForbidden", Category: "authorization", Severity: "hard_reject", Description: "Transaction forbidden on this type of account (e.g., credit/debit block on savings or escrow account).", Remediation: "Use a standard operating checking account or enable the rail on the account agreement."},
	{Code: "AG02", Name: "InvalidBankOperationCode", Category: "format", Severity: "hard_reject", Description: "Bank operation code or service level (<SvcLvl>/<LclInstrm>) specified in the message is not valid for receiver.", Remediation: "Verify <SvcLvl><Cd> (e.g. SEPA, URGP) and <LclInstrm> against your bank's MIG."},
	{Code: "AGNT", Name: "IncorrectAgent", Category: "agent", Severity: "hard_reject", Description: "Agent in the payment workflow is incorrect or unable to process.", Remediation: "Verify <CdtrAgt><FinInstnId><BICFI> or clearing system member ID."},
	{Code: "AM01", Name: "ZeroAmount", Category: "amount", Severity: "hard_reject", Description: "Specified message amount is equal to zero.", Remediation: "Remove zero-value transactions from pain.001 before submission."},
	{Code: "AM02", Name: "NotAllowedAmount", Category: "amount", Severity: "hard_reject", Description: "Specific transaction/message amount is greater than allowed maximum (e.g., SCT Inst €100k limit or FedNow cap).", Remediation: "Split the payment or route over standard wire/SCT instead of an instant rail."},
	{Code: "AM03", Name: "NotAllowedCurrency", Category: "amount", Severity: "hard_reject", Description: "Specified message amount is in a non-processable currency outside of existing agreement.", Remediation: "Use the account's permitted settlement currency (e.g. EUR for SEPA)."},
	{Code: "AM04", Name: "InsufficientFunds", Category: "amount", Severity: "soft_retry", Description: "Amount of funds available to cover specified message amount is insufficient.", Remediation: "Fund the debtor account (or verify intraday credit line) and re-initiate the payment."},
	{Code: "AM05", Name: "Duplication", Category: "duplicate", Severity: "hard_reject", Description: "Duplication detected at transaction level.", Remediation: "Check prior pain.002/camt.053 statements before retrying to avoid double-paying."},
	{Code: "AM09", Name: "WrongAmount", Category: "amount", Severity: "hard_reject", Description: "Amount received is not the amount agreed or expected.", Remediation: "Reconcile <InstdAmt> against the invoice/mandate cap."},
	{Code: "AM10", Name: "InvalidControlSum", Category: "amount", Severity: "hard_reject", Description: "Sum of instructed amounts does not equal <CtrlSum> in GrpHdr or PmtInf.", Remediation: "Recompute <CtrlSum> using exact integer minor units (r88lint check validates CtrlSum before upload)."},
	{Code: "AM18", Name: "InvalidNumberOfTransactions", Category: "amount", Severity: "hard_reject", Description: "Number of transactions is invalid or does not equal <NbOfTxs>.", Remediation: "Ensure <GrpHdr><NbOfTxs> and <PmtInf><NbOfTxs> match the exact count of <CdtTrfTxInf> elements."},
	{Code: "ARJT", Name: "AlreadyRejected", Category: "duplicate", Severity: "hard_reject", Description: "Transaction has already been rejected previously.", Remediation: "Generate a fresh MsgId/PmtInfId/EndToEndId if re-submitting a corrected instruction."},
	{Code: "BE01", Name: "InconsistentWithEndCustomer", Category: "account", Severity: "hard_reject", Description: "Identification of end customer is not consistent with associated account number (Confirmation of Payee / name mismatch).", Remediation: "Match <Cdtr><Nm> exactly to the legal account holder name registered at the beneficiary bank."},
	{Code: "BE04", Name: "MissingCreditorAddress", Category: "regulatory", Severity: "hard_reject", Description: "Specification of creditor's address, which is required for payment, is missing/not correct.", Remediation: "Populate structured <Cdtr><PstlAdr> (<StrtNm>, <PstCd>, <TwnNm>, <Ctry>) as required for ISO 20022 cross-border/CBPR+."},
	{Code: "BE05", Name: "UnrecognisedInitiatingParty", Category: "authorization", Severity: "hard_reject", Description: "Party who initiated the message is not recognised by the end customer's bank.", Remediation: "Check <InitgPty><Id><OrgId> against the Service User Number / corporate bank agreement."},
	{Code: "BE06", Name: "UnknownEndCustomer", Category: "account", Severity: "hard_reject", Description: "End customer specified is not known at associated Sort/National Bank Code or does not exist.", Remediation: "Verify beneficiary name and national bank identifier."},
	{Code: "BE07", Name: "MissingDebtorAddress", Category: "regulatory", Severity: "hard_reject", Description: "Specification of debtor's address, which is required for payment, is missing/not correct.", Remediation: "Populate structured <Dbtr><PstlAdr> including <Ctry> and <TwnNm>."},
	{Code: "CH03", Name: "RequestedExecutionDateOrRequestedCollectionDateTooFarInFuture", Category: "format", Severity: "hard_reject", Description: "Value in <ReqdExctnDt> or <ReqdColltnDt> is too far in the future.", Remediation: "Adjust <ReqdExctnDt> within the bank's allowed forward-dating window (typically 30-90 days)."},
	{Code: "CH04", Name: "RequestedExecutionDateOrRequestedCollectionDateTooFarInPast", Category: "format", Severity: "hard_reject", Description: "Value in <ReqdExctnDt> or <ReqdColltnDt> is too far in the past.", Remediation: "Set <ReqdExctnDt> to today's or next TARGET2/banking business day."},
	{Code: "CH11", Name: "CreditorIdentifierIncorrect", Category: "mandate", Severity: "hard_reject", Description: "Value in Creditor Scheme Identification (<CdtrSchmeId>) is incorrect.", Remediation: "Validate the SEPA Creditor Identifier (e.g. DE98ZZZ09999999999) format and check digits."},
	{Code: "CNOR", Name: "CreditorBankIsNotRegistered", Category: "agent", Severity: "hard_reject", Description: "Creditor bank is not registered under this BIC in the CSM.", Remediation: "Check whether the beneficiary bank supports the chosen scheme (e.g. SCT Inst) and verify BICFI."},
	{Code: "CURR", Name: "IncorrectCurrency", Category: "amount", Severity: "hard_reject", Description: "Currency of the payment is incorrect for the target account or clearing scheme.", Remediation: "Verify <InstdAmt Ccy=...> matches the clearing rail and destination account currency."},
	{Code: "CUST", Name: "RequestedByCustomer", Category: "authorization", Severity: "hard_reject", Description: "Cancellation or rejection requested by the debtor/initiating customer.", Remediation: "No automatic retry; confirm cancellation with treasury approver."},
	{Code: "DNOR", Name: "DebtorBankIsNotRegistered", Category: "agent", Severity: "hard_reject", Description: "Debtor bank is not registered under this BIC in the CSM.", Remediation: "Verify <DbtrAgt><FinInstnId><BICFI>."},
	{Code: "DS04", Name: "OrderRejected", Category: "authorization", Severity: "hard_reject", Description: "The order was rejected by the bank side (e.g. invalid EBICS/H2H signature or expired approval window).", Remediation: "Check bank portal / EBICS signature log and re-sign with authorized corporate signer."},
	{Code: "DS0G", Name: "SignerNotAllowed", Category: "authorization", Severity: "hard_reject", Description: "Signer is not allowed to sign this operation type or amount limit.", Remediation: "Submit with an authorized signer meeting the dual-control / amount mandate."},
	{Code: "DT01", Name: "InvalidDate", Category: "format", Severity: "hard_reject", Description: "Invalid date (e.g. wrong settlement date, non-banking holiday, or invalid ISO date).", Remediation: "Ensure <ReqdExctnDt> is a valid YYYY-MM-DD banking business date."},
	{Code: "DT02", Name: "InvalidCreationDate", Category: "format", Severity: "hard_reject", Description: "Invalid <CreDtTm> creation date/time.", Remediation: "Emit RFC3339/ISO-8601 UTC timestamp in <GrpHdr><CreDtTm>."},
	{Code: "DU01", Name: "DuplicateMessageID", Category: "duplicate", Severity: "hard_reject", Description: "Message Identification (<GrpHdr><MsgId>) is not unique.", Remediation: "Generate a fresh unique <MsgId> per pain.001 batch submission."},
	{Code: "DU02", Name: "DuplicatePaymentInformationID", Category: "duplicate", Severity: "hard_reject", Description: "Payment Information Identification (<PmtInfId>) is not unique.", Remediation: "Use a unique <PmtInfId> per payment block."},
	{Code: "DU03", Name: "DuplicateTransaction", Category: "duplicate", Severity: "hard_reject", Description: "Transaction is a duplicate of a previously processed transaction.", Remediation: "Audit prior submissions before re-issuing with a new <EndToEndId>."},
	{Code: "DU04", Name: "DuplicateEndToEndID", Category: "duplicate", Severity: "hard_reject", Description: "End To End ID (<EndToEndId>) is not unique within the batch or lookback window.", Remediation: "Ensure every <CdtTrfTxInf> has a globally unique <EndToEndId> (max 35 chars)."},
	{Code: "DU05", Name: "DuplicateInstructionID", Category: "duplicate", Severity: "hard_reject", Description: "Instruction ID (<InstrId>) is not unique.", Remediation: "Generate unique <InstrId> values per payment instruction."},
	{Code: "ED05", Name: "SettlementFailed", Category: "technical", Severity: "soft_retry", Description: "Settlement of the transaction has failed between clearing participants.", Remediation: "Inspect clearing/cut-off logs; coordinate retry with bank operations."},
	{Code: "ERIN", Name: "ERINotAvailable", Category: "format", Severity: "hard_reject", Description: "Extended Remittance Information (ERI) option is not supported for this rail.", Remediation: "Use standard <RmtInf><Ustrd> (<=140 chars) instead of ERI."},
	{Code: "FF01", Name: "InvalidFileFormat", Category: "format", Severity: "hard_reject", Description: "File format is incomplete or invalid (XSD schema or bank MIG violation).", Remediation: "Validate XML against the target pain.001 XSD and run r88lint check for IBAN/character-set compliance."},
	{Code: "FF05", Name: "InvalidLocalInstrumentCode", Category: "format", Severity: "hard_reject", Description: "Local Instrument code (<LclInstrm>) is invalid for the requested service.", Remediation: "Set <LclInstrm><Cd> appropriately (e.g. CORE, B2B for SDD, or INST for instant)."},
	{Code: "FOCR", Name: "FollowingCancellationRequest", Category: "authorization", Severity: "hard_reject", Description: "Return/rejection following a cancellation or recall request.", Remediation: "Confirm recall status and close open AP/AR item."},
	{Code: "FRAD", Name: "FraudulentOrigin", Category: "regulatory", Severity: "hard_reject", Description: "Returned or rejected due to suspected fraudulent origin.", Remediation: "Escalate immediately to treasury fraud/compliance team; do not automatically retry."},
	{Code: "MD01", Name: "NoMandate", Category: "mandate", Severity: "hard_reject", Description: "No valid SEPA Direct Debit mandate exists between creditor and debtor.", Remediation: "Obtain a signed SDD mandate (<MndtId> + <DtOfSgntr>) before collecting."},
	{Code: "MD02", Name: "MissingMandatoryInformationInMandate", Category: "mandate", Severity: "hard_reject", Description: "Mandate related information data is missing or incorrect.", Remediation: "Populate <DrctDbtTx><MndtRltdInf> (<MndtId>, <DtOfSgntr>, <AmdmntInd>)."},
	{Code: "MD06", Name: "RefundRequestByEndCustomer", Category: "mandate", Severity: "hard_reject", Description: "Return of funds requested by end customer (SEPA Core 8-week unconditional refund).", Remediation: "Record customer chargeback/refund and follow up with customer directly."},
	{Code: "MD07", Name: "EndCustomerDeceased", Category: "account", Severity: "hard_reject", Description: "End customer is deceased.", Remediation: "Close customer billing mandate and handle through estate process."},
	{Code: "MS02", Name: "NotSpecifiedReasonCustomerGenerated", Category: "authorization", Severity: "hard_reject", Description: "Reason has not been specified by end customer.", Remediation: "Contact customer for payment arrangement."},
	{Code: "MS03", Name: "NotSpecifiedReasonAgentGenerated", Category: "technical", Severity: "soft_retry", Description: "Reason has not been specified by agent / bank.", Remediation: "Check <AddtlInf> narrative or contact bank relationship support."},
	{Code: "NARR", Name: "Narrative", Category: "format", Severity: "hard_reject", Description: "Reason is provided as narrative information in AdditionalInformation (<AddtlInf>).", Remediation: "Inspect the transaction's <AddtlInf> field for bank-specific diagnostic details."},
	{Code: "NOAS", Name: "NoAnswerFromCustomer", Category: "authorization", Severity: "soft_retry", Description: "No response from beneficiary/customer within timeout.", Remediation: "Re-verify counterparty status before re-initiating."},
	{Code: "RC01", Name: "BankIdentifierIncorrect", Category: "agent", Severity: "hard_reject", Description: "Bank identifier (BIC or routing number) is invalid or missing.", Remediation: "Verify 8/11-char BICFI or 9-digit ABA Mod-10 routing number."},
	{Code: "RC07", Name: "InvalidBICIdentifier", Category: "agent", Severity: "hard_reject", Description: "BIC identifier is incorrect or not registered.", Remediation: "Look up the correct active BIC for the beneficiary IBAN."},
	{Code: "RF01", Name: "NotUniqueTransactionReference", Category: "duplicate", Severity: "hard_reject", Description: "Transaction reference is not unique within the message.", Remediation: "Ensure <EndToEndId> / <InstrId> is unique across all instructions."},
	{Code: "RR01", Name: "MissingDebtorAccountOrIdentification", Category: "regulatory", Severity: "hard_reject", Description: "Specification of the debtor's account or unique identification needed for reasons of regulatory requirements is insufficient or missing.", Remediation: "Provide full debtor name, structured address, and account/OrgId."},
	{Code: "RR02", Name: "MissingDebtorNameOrAddress", Category: "regulatory", Severity: "hard_reject", Description: "Specification of the debtor's name and/or address needed for regulatory requirements (AML/Travel Rule) is insufficient or missing.", Remediation: "Populate <Dbtr><Nm> and structured <Dbtr><PstlAdr> (<Ctry>, <TwnNm>, <StrtNm>)."},
	{Code: "RR03", Name: "MissingCreditorNameOrAddress", Category: "regulatory", Severity: "hard_reject", Description: "Specification of the creditor's name and/or address needed for regulatory requirements (AML/Travel Rule) is insufficient or missing.", Remediation: "Populate <Cdtr><Nm> and structured <Cdtr><PstlAdr> (<Ctry>, <TwnNm>, <StrtNm>)."},
	{Code: "RR04", Name: "RegulatoryReason", Category: "regulatory", Severity: "hard_reject", Description: "Regulatory/compliance/sanctions screening rejection.", Remediation: "Review AML/sanctions screening details with your compliance team and bank before re-submitting."},
	{Code: "SL01", Name: "SpecificServiceOfferedByDebtorAgent", Category: "authorization", Severity: "hard_reject", Description: "Due to specific service offered by the debtor agent (e.g., Positive Pay / direct debit block / whitelist restriction).", Remediation: "Authorize the creditor/instruction in your bank's Positive Pay or SDD whitelist portal."},
	{Code: "TECH", Name: "TechnicalProblem", Category: "technical", Severity: "soft_retry", Description: "Technical problems resulting in erroneous transaction or timeout.", Remediation: "Wait for bank channel recovery, confirm status via camt.053/pain.002, and safely retry if not booked."},
	{Code: "TM01", Name: "InvalidCutOffTime", Category: "technical", Severity: "soft_retry", Description: "Associated message or payment was received after agreed processing cut-off time.", Remediation: "Resubmit for the next banking business day or use an instant/24x7 clearing rail."},
}

var reasonIndex = func() map[string]CodeInfo {
	m := make(map[string]CodeInfo, len(reasonCatalog))
	for _, c := range reasonCatalog {
		m[c.Code] = c
	}
	return m
}()

// Lookup returns metadata for an ISO 20022 ExternalStatusReason1Code (case-insensitive).
func Lookup(code string) (CodeInfo, bool) {
	c, ok := reasonIndex[strings.ToUpper(strings.TrimSpace(code))]
	return c, ok
}

// LookupStatus returns metadata for an ISO 20022 payment/group status code (e.g. ACCP, ACSP, RJCT, PDNG).
func LookupStatus(sts string) (StatusInfo, bool) {
	s, ok := statusCatalog[strings.ToUpper(strings.TrimSpace(sts))]
	return s, ok
}

// All returns a sorted slice of all cataloged ISO 20022 ExternalStatusReason1Code entries.
func All() []CodeInfo {
	out := make([]CodeInfo, len(reasonCatalog))
	copy(out, reasonCatalog)
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

// AllStatuses returns all cataloged ISO 20022 payment/group status codes sorted by code.
func AllStatuses() []StatusInfo {
	out := make([]StatusInfo, 0, len(statusCatalog))
	for _, v := range statusCatalog {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

// Search filters ISO 20022 reason codes and payment/group status codes by optional query
// (matching code, name, category, description, remediation) and category (including "status").
// Always returns a non-nil slice so JSON marshaling emits [] rather than null.
func Search(query, category string) []CodeInfo {
	q := strings.ToLower(strings.TrimSpace(query))
	cat := strings.ToLower(strings.TrimSpace(category))
	candidates := All()
	for _, st := range AllStatuses() {
		candidates = append(candidates, CodeInfo{
			Code:        st.Code,
			Name:        st.Name,
			Category:    "status",
			Severity:    st.Severity,
			Description: st.Description,
		})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Code < candidates[j].Code })

	out := make([]CodeInfo, 0)
	for _, item := range candidates {
		if cat != "" && item.Category != cat {
			continue
		}
		if q != "" {
			hay := strings.ToLower(item.Code + " " + item.Name + " " + item.Category + " " + item.Description + " " + item.Remediation)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, item)
	}
	return out
}
