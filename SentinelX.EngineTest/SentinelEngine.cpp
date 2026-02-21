#include "SentinelEngine.h"
#include <iostream>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")
#include <algorithm>
#include <fstream>
#include <ctime>

ScanResult SentinelEngine::runScan(Mode mode)
{
    ScanResult result;

    performProcessEnumeration(result);
    performCrossViewCheck(result);
    performIntegrityValidation(result);
    performSignatureDetection(result);
    performAutoTermination(result);
    calculateOverallRisk(result);
    writeLog(result);

    return result;
}

void SentinelEngine::performProcessEnumeration(ScanResult& result)
{
    std::cout << "[Engine] Enumerating processes...\n";

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

    if (snapshot == INVALID_HANDLE_VALUE)
    {
        std::cout << "Failed to create process snapshot.\n";
        return;
    }

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(snapshot, &pe))
    {
        do
        {
            ProcessInfo proc;

            proc.pid = pe.th32ProcessID;
            proc.parentPid = pe.th32ParentProcessID;
            proc.name = pe.szExeFile;
            proc.threadCount = pe.cntThreads;

            result.toolHelpPids.push_back(proc.pid);
            result.allProcesses.push_back(proc);
            result.totalProcesses++;

        } while (Process32Next(snapshot, &pe));
    }

    CloseHandle(snapshot);
}

void SentinelEngine::performCrossViewCheck(ScanResult& result)
{
    std::cout << "[Engine] Performing cross-view detection...\n";

    DWORD processIds[1024];
    DWORD bytesReturned;

    if (!EnumProcesses(processIds, sizeof(processIds), &bytesReturned))
    {
        std::cout << "PSAPI enumeration failed.\n";
        return;
    }

    int count = bytesReturned / sizeof(DWORD);
    result.psapiCount = count;

    for (int i = 0; i < count; i++)
    {
        if (processIds[i] != 0)
        {
            result.psapiPids.push_back(processIds[i]);
        }
    }

    // Compare ToolHelp vs PSAPI
    for (auto pid : result.toolHelpPids)
    {
        bool found = false;

        for (auto psapiPid : result.psapiPids)
        {
            if (pid == psapiPid)
            {
                found = true;
                break;
            }
        }

        if (!found)
        {
            result.crossViewMismatches++;

            ProcessInfo suspicious;
            suspicious.pid = pid;
            suspicious.name = L"Hidden or Terminated Process";
            suspicious.riskScore = 50;
            suspicious.riskLevel = "HIGH";

            result.suspiciousProcesses.push_back(suspicious);
        }
    }
}

void SentinelEngine::performIntegrityValidation(ScanResult& result)
{
    std::cout << "[Engine] Performing integrity validation...\n";

    for (const auto& proc : result.allProcesses)
    {
        // Skip System Idle and System process
        if (proc.pid <= 4)
            continue;

        bool parentExists = false;

        for (const auto& parent : result.allProcesses)
        {
            if (proc.parentPid == parent.pid)
            {
                parentExists = true;
                break;
            }
        }

        if (!parentExists)
        {
            if (proc.name == L"svchost.exe" ||
                proc.name == L"explorer.exe" ||
                proc.name == L"conhost.exe" ||
                proc.name == L"RuntimeBroker.exe" ||
                proc.name == L"SearchHost.exe")
            {
                continue;
            }
            result.integrityWarnings++;

            ProcessInfo suspicious = proc;
            suspicious.riskScore += 20;
            suspicious.riskLevel = "MODERATE";

            result.suspiciousProcesses.push_back(suspicious);
        }
    }
}

void SentinelEngine::performSignatureDetection(ScanResult& result)
{
    std::cout << "[Engine] Performing signature detection...\n";

    std::vector<std::wstring> suspiciousKeywords =
    {
        L"cheat",
        L"x64dbg",
        L"ollydbg",
        L"ida",
        L"wireshark",
        L"processhacker",
        L"fiddler",
        L"charles"
    };

    for (const auto& proc : result.allProcesses)
    {
        for (const auto& keyword : suspiciousKeywords)
        {
            std::wstring lowerName = proc.name;
            std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::towlower);

            std::wstring lowerBad = keyword;
            std::transform(lowerBad.begin(), lowerBad.end(), lowerBad.begin(), ::towlower);

            if (lowerName.find(lowerBad) != std::wstring::npos)
            {
                result.integrityWarnings++;
                result.criticalThreatDetected = true;

                ProcessInfo suspicious = proc;
                suspicious.riskScore += 70;
                suspicious.riskLevel = "HIGH";

                result.suspiciousProcesses.push_back(suspicious);

                std::wcout << L"[ALERT] Suspicious Tool Detected: "
                    << proc.name << L"\n";
                std::wcout << L"Process: " << proc.name << L"\n";
            }
        }
    }
}

void SentinelEngine::performAutoTermination(ScanResult& result)
{
    std::cout << "[Engine] Performing auto-termination...\n";

    for (const auto& proc : result.suspiciousProcesses)
    {
        if (proc.riskLevel == "HIGH")
        {
            HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, proc.pid);

            if (hProcess)
            {
                if (TerminateProcess(hProcess, 1))
                {
                    std::wcout << L"[ACTION] Terminated process: "
                        << proc.name
                        << L" (PID: " << proc.pid << L")\n";

                    result.terminatedProcesses++;
                }
                else
                {
                    std::wcout << L"[WARNING] Failed to terminate: "
                        << proc.name << L"\n";
                }

                CloseHandle(hProcess);
            }
        }
    }
}

void SentinelEngine::calculateOverallRisk(ScanResult& result)
{
    std::cout << "Critical flag: " << result.criticalThreatDetected << "\n";
    if (result.criticalThreatDetected)
    {
        result.overallRiskLevel = "HIGH";
    }
    else if (result.crossViewMismatches > 2)
    {
        result.overallRiskLevel = "HIGH";
    }
    else if (result.crossViewMismatches > 0)
    {
        result.overallRiskLevel = "MODERATE";
    }
    else if (result.integrityWarnings > 10)
    {
        result.overallRiskLevel = "MODERATE";
    }
    else if (!result.suspiciousProcesses.empty())
    {
        result.overallRiskLevel = "LOW";
    }
    else
    {
        result.overallRiskLevel = "SAFE";
    }
}

void SentinelEngine::writeLog(const ScanResult& result)
{
    std::ofstream logFile("SentinelX.log", std::ios::app);

    if (!logFile.is_open())
        return;

    std::time_t now = std::time(nullptr);
    char timeBuffer[100];
    ctime_s(timeBuffer, sizeof(timeBuffer), &now);

    logFile << "=============================\n";
    logFile << "Scan Time: " << timeBuffer;
    logFile << "Total Processes: " << result.totalProcesses << "\n";
    logFile << "Cross-View Mismatches: " << result.crossViewMismatches << "\n";
    logFile << "Integrity Warnings: " << result.integrityWarnings << "\n";
    logFile << "Terminated Processes: " << result.terminatedProcesses << "\n";
    logFile << "Overall Risk: " << result.overallRiskLevel << "\n";

    if (!result.suspiciousProcesses.empty())
    {
        logFile << "--- Suspicious Processes ---\n";

        for (const auto& proc : result.suspiciousProcesses)
        {
            logFile << "PID: " << proc.pid
                << " | Risk: " << proc.riskLevel
                << "\n";
        }
    }

    logFile << "\n";
    logFile.close();
}