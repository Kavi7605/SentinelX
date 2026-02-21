#pragma once
#include <vector>
#include <string>
#include "ProcessInfo.h"

struct ScanResult
{
    int totalProcesses = 0;
    int crossViewMismatches = 0;
    int integrityWarnings = 0;
    int psapiCount = 0;
    bool criticalThreatDetected = false;
    int terminatedProcesses = 0;

    std::vector<ProcessInfo> suspiciousProcesses;
    std::vector<unsigned long> toolHelpPids;
    std::vector<unsigned long> psapiPids;
    std::vector<ProcessInfo> allProcesses;

    std::string overallRiskLevel = "LOW";
};