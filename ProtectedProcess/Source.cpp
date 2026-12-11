
#include <Windows.h>
#include <iostream>
#include <stdio.h>
#include <string.h>

// файл используется для демонстрации защиты от dll иньекции.
// для защиты будем использовать системную политику PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON
// она разрешает загружать в процесс только dll, подписанные самой компанией Microsoft, попытка запустить другую провалится

// Эту политику нельзя применить к уже существующему процессу, можно установить только в момент запуска процесса,
// поэтому будем использовать прием самоперезапуска: процесс сам находит путь к своему .exe и запускает свою копию с установленной политикой, родитель
// при этом завершается


// метод запускает новый процесс от родительского с условием, что только подписанные microsoft dll могут быть загружены в него
BOOL CreateProcessWithBlockDllPolicy(
    IN LPSTR lpProcessPath,  // путь к исполняемому файлу
    OUT DWORD* dwProcessId,  // PID созданного процесса
    OUT HANDLE* hProcess,  // хэндл созданного процесса
    OUT HANDLE* hThread) // хэндл главного потока
{
    // расширенная структура атрибутов процесса, сюда будем зашивать политику PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON
    STARTUPINFOEXA SiEx = { 0 };
    PROCESS_INFORMATION Pi = { 0 };
    SIZE_T sAttrSize = NULL;
 
    if (lpProcessPath == NULL)
        return FALSE;
 
    // обнуляем структуры безопасным образом, они уйдут в системные вызовы
    RtlSecureZeroMemory(&SiEx, sizeof(STARTUPINFOEXA));
    RtlSecureZeroMemory(&Pi, sizeof(PROCESS_INFORMATION));
 
    SiEx.StartupInfo.cb = sizeof(STARTUPINFOEXA);
    SiEx.StartupInfo.dwFlags = EXTENDED_STARTUPINFO_PRESENT; // установим флаг, что мы передаем расширенную структуру с атрибутами
 
    // подготовим список атрибутов, вызовем метод с null буфером, чтобв узнать нужный размер буфера  ( первый вызов )
    InitializeProcThreadAttributeList(NULL, 1, NULL, &sAttrSize);
 
    LPPROC_THREAD_ATTRIBUTE_LIST pAttrBuf =
        (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(
            GetProcessHeap(),
            HEAP_ZERO_MEMORY,
            sAttrSize
        );
 
    // второй вызов уже с реальным буфером нужного размера - инициализируем структуру списка атрибутов   
    if (!InitializeProcThreadAttributeList( pAttrBuf, 1, NULL, &sAttrSize)) {
        printf("[!] InitializeProcThreadAttributeList Failed With Error: %d\n", GetLastError());
        return FALSE;
    }
 
    // добавляем политику в список атрибутов для будущего процесса
    DWORD64 dwPolicy = PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON; 
    if (!UpdateProcThreadAttribute(
        pAttrBuf,
        NULL,
        PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
        &dwPolicy,
        sizeof(DWORD64),
        NULL,
        NULL))
    {
        printf("[!] UpdateProcThreadAttribute Failed With Error: %d\n",  GetLastError());
        return FALSE;
    }
 
    // привязываем собранныц список атрибутов к заранее созданной структуре
    SiEx.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)pAttrBuf;
 
    // запускаем новый процесс
    if (!CreateProcessA(
        NULL,
        lpProcessPath,
        NULL,
        NULL,
        FALSE,
        EXTENDED_STARTUPINFO_PRESENT,
        NULL,
        NULL,
        &SiEx.StartupInfo,
        &Pi))
    {
        printf("[!] CreateProcessA Failed With Error: %d\n",  GetLastError());
        return FALSE;
    }
 
    // информация о созданном процессе - возвращаем
    *dwProcessId = Pi.dwProcessId;
    *hProcess = Pi.hProcess;
    *hThread = Pi.hThread;
 
    // список атрибутов больше не нужен, освобождаем память после них
    DeleteProcThreadAttributeList(pAttrBuf);
    HeapFree(GetProcessHeap(), 0, pAttrBuf);
 
    if (*dwProcessId != NULL && *hProcess != NULL && *hThread != NULL)
        return TRUE;
    else
        return FALSE;
}
 
 

#define STOP_ARG "xakep"  // флаг для небезопасного запуска файла в качестве примера
 
int main(int argc, char* argv[])
{
    DWORD dwProcessId = NULL;
 
    HANDLE hProcess = NULL;
    HANDLE hThread = NULL;
  
    if (argc == 2 && (strcmp(argv[1], STOP_ARG) == 0))
    {
        printf("[+] Process Is Now Protected With The Block Dll Policy\n");
 
        // Основной код защищённого процесса
 
        int counter = 0;
 
        while (true)
        {
            std::cout << "Processing - " << counter++ << std::endl;
            Sleep(1000);
        }
    }
    else
    {
        printf("[!] Local Process Is Not Protected With The Block Dll Policy\n");
 
        CHAR pcFilename[MAX_PATH * 2];  // резервируем место под название файла
 
        // узнаем путь к собственному .exe файлу, чтобы перезапустить копию
        if (!GetModuleFileNameA(NULL, (LPSTR)&pcFilename, MAX_PATH * 2))
        {
            printf("[!] GetModuleFileNameA Failed With Error: %d\n", GetLastError()); 
            return -1;
        }
 

        // готовим буфер для командной строки под имя запускаемого файла ( с учетом всех флагов взяли ) и выделяем память под это
        DWORD dwBufferSize = (DWORD)(lstrlenA(pcFilename) + lstrlenA(STOP_ARG) + 0xFF);
        CHAR* pcBuffer = (CHAR*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwBufferSize);
 
        if (!pcBuffer)
            return FALSE;
 
        // склеиваем путь к себе   
        sprintf_s(pcBuffer, dwBufferSize, "%s %s", pcFilename, STOP_ARG);
 
        // запускаем защищенную копию самого себя
        if (!CreateProcessWithBlockDllPolicy(pcBuffer, &dwProcessId, &hProcess, &hThread))
        {
            return -1;
        }
 
        // очищаем память под буфер после запуска
        HeapFree(GetProcessHeap(), 0, pcBuffer);
 
        printf("[i] Process Created With Pid %d\n", dwProcessId);
    }
  
    return 0;
}