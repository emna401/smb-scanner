from burp import IBurpExtender, IScannerCheck
import re

class BurpSMBChecker(IBurpExtender, IScannerCheck):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        callbacks.setExtensionName("SMB Share Detector")
        callbacks.registerScannerCheck(self)
        print("[+] SMB Share Detector loaded")
    
    def doPassiveScan(self, baseRequestResponse):
        issues = []
        response = baseRequestResponse.getResponse()
        if response:
            response_str = response.tostring()
            smb_patterns = [
                r'\\\\[0-9a-zA-Z.-]+\\[^\\\s]+',
                r'smb://[0-9a-zA-Z.-]+/[^\s]+'
            ]
            for pattern in smb_patterns:
                matches = re.findall(pattern, response_str)
                for match in matches:
                    issues.append(SMBIssue(baseRequestResponse, match))
        return issues
    
    def consolidateDuplicateIssues(self, existingIssue, newIssue):
        return -1 if existingIssue.getIssueName() == newIssue.getIssueName() else 0

class SMBIssue:
    def __init__(self, requestResponse, smb_path):
        self._requestResponse = requestResponse
        self._smb_path = smb_path
    def getUrl(self): return self._requestResponse.getUrl()
    def getIssueName(self): return "SMB Share Exposure"
    def getIssueDetail(self): return f"SMB share detected: {self._smb_path}"
    def getSeverity(self): return "Information"
