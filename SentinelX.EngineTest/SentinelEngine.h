#pragma once
#include "ScanResult.h"

enum Mode
{
    SECURITY = 0,
    ACADEMIC = 1,
    GAME = 2
};

class SentinelEngine
{
public:
    ScanResult runScan(Mode mode);

private:
    void performProcessEnumeration(ScanResult& result);
    void performCrossViewCheck(ScanResult& result);
    void performIntegrityValidation(ScanResult& result);
    void calculateOverallRisk(ScanResult& result);
    void performSignatureDetection(ScanResult& result);
    void performAutoTermination(ScanResult& result);
    void writeLog(const ScanResult& result);
};