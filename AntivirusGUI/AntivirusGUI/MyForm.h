#pragma once

#include <msclr/marshal_cppstd.h>
#include <windows.h>
#include <string>
#include <vector>

namespace AntivirusGUI {

    using namespace System;
    using namespace System::ComponentModel;
    using namespace System::Collections;
    using namespace System::Windows::Forms;
    using namespace System::Data;
    using namespace System::Drawing;
    using namespace System::IO;
    using namespace System::Threading;
    using namespace Microsoft::Win32;

    public ref class DetailsForm : public System::Windows::Forms::Form
    {
    private:
        TextBox^ txtDetails;
    public:
        DetailsForm(String^ detailsText) {
            this->Text = L"Детали защиты";
            this->Size = System::Drawing::Size(500, 350);
            this->StartPosition = FormStartPosition::CenterParent;
            this->BackColor = Color::White;
            this->FormBorderStyle = System::Windows::Forms::FormBorderStyle::FixedDialog;
            this->MaximizeBox = false;
            this->MinimizeBox = false;
            this->ShowIcon = false;

            Label^ lbl = gcnew Label();
            lbl->Text = L"Сводка последнего сканирования:";
            lbl->Font = gcnew System::Drawing::Font(L"Segoe UI Semibold", 12);
            lbl->Location = Point(20, 20);
            lbl->AutoSize = true;

            txtDetails = gcnew TextBox();
            txtDetails->Multiline = true;
            txtDetails->ReadOnly = true;
            txtDetails->ScrollBars = ScrollBars::Vertical;
            txtDetails->Location = Point(20, 60);
            txtDetails->Size = System::Drawing::Size(440, 220);
            txtDetails->Font = gcnew System::Drawing::Font(L"Segoe UI", 10);
            txtDetails->BackColor = Color::WhiteSmoke;
            txtDetails->Text = detailsText;

            this->Controls->Add(lbl);
            this->Controls->Add(txtDetails);
        }
    };

    public ref class ReportsForm : public System::Windows::Forms::Form
    {
    private:
        TextBox^ txtLogs;
        Button^ btnClear;
    public:
        ReportsForm() {
            this->Text = L"Отчеты защиты (Журнал событий)";
            this->Size = System::Drawing::Size(700, 450);
            this->StartPosition = FormStartPosition::CenterParent;
            this->BackColor = Color::White;

            Label^ lbl = gcnew Label();
            lbl->Text = L"Журнал работы EDR-сенсора:";
            lbl->Font = gcnew System::Drawing::Font(L"Segoe UI Semibold", 12);
            lbl->Location = Point(20, 20);
            lbl->AutoSize = true;

            txtLogs = gcnew TextBox();
            txtLogs->Multiline = true;
            txtLogs->ScrollBars = ScrollBars::Vertical;
            txtLogs->ReadOnly = true;
            txtLogs->Location = Point(20, 60);
            txtLogs->Size = System::Drawing::Size(640, 280);
            txtLogs->Font = gcnew System::Drawing::Font(L"Consolas", 9);
            txtLogs->BackColor = Color::WhiteSmoke;

            btnClear = gcnew Button();
            btnClear->Text = L"Очистить журнал";
            btnClear->Location = Point(20, 350);
            btnClear->Size = System::Drawing::Size(150, 35);
            btnClear->Click += gcnew System::EventHandler(this, &ReportsForm::btnClear_Click);

            this->Controls->Add(lbl);
            this->Controls->Add(txtLogs);
            this->Controls->Add(btnClear);

            LoadLogs();
        }
    private:
        void LoadLogs() {
            String^ logPath = "C:\\AV_Quarantine\\edr_events.log";
            if (File::Exists(logPath)) {
                try {
                    FileStream^ fs = gcnew FileStream(logPath, FileMode::Open, FileAccess::Read, FileShare::ReadWrite);
                    StreamReader^ sr = gcnew StreamReader(fs, System::Text::Encoding::UTF8);
                    txtLogs->Text = sr->ReadToEnd();
                    sr->Close();
                    fs->Close();

                    txtLogs->SelectionStart = txtLogs->Text->Length;
                    txtLogs->ScrollToCaret();
                }
                catch (...) { txtLogs->Text = L"Ошибка чтения журнала."; }
            }
            else {
                txtLogs->Text = L"Журнал пуст.";
            }
        }

        void btnClear_Click(Object^ sender, EventArgs^ e) {
            String^ logPath = "C:\\AV_Quarantine\\edr_events.log";
            if (File::Exists(logPath)) {
                try { File::WriteAllText(logPath, ""); LoadLogs(); }
                catch (...) {}
            }
        }
    };

    public ref class WhitelistForm : public System::Windows::Forms::Form
    {
    private:
        System::Windows::Forms::ListBox^ listBoxFiles;
        System::Windows::Forms::Button^ btnRemove;
        System::Windows::Forms::Label^ lblTitle;

    public:
        WhitelistForm()
        {
            this->Text = L"Исключения антивируса (Белый список)";
            this->Size = System::Drawing::Size(600, 400);
            this->StartPosition = FormStartPosition::CenterParent;
            this->FormBorderStyle = System::Windows::Forms::FormBorderStyle::FixedDialog;
            this->MaximizeBox = false;
            this->MinimizeBox = false;
            this->BackColor = Color::White;

            lblTitle = gcnew System::Windows::Forms::Label();
            lblTitle->Text = L"Доверенные файлы (не сканируются):";
            lblTitle->Font = gcnew System::Drawing::Font(L"Segoe UI Semibold", 14);
            lblTitle->Location = System::Drawing::Point(20, 20);
            lblTitle->AutoSize = true;

            listBoxFiles = gcnew System::Windows::Forms::ListBox();
            listBoxFiles->Location = System::Drawing::Point(25, 60);
            listBoxFiles->Size = System::Drawing::Size(530, 240);
            listBoxFiles->Font = gcnew System::Drawing::Font(L"Segoe UI", 10);

            btnRemove = gcnew System::Windows::Forms::Button();
            btnRemove->Text = L"Удалить из исключений";
            btnRemove->Location = System::Drawing::Point(25, 310);
            btnRemove->Size = System::Drawing::Size(220, 40);
            btnRemove->Font = gcnew System::Drawing::Font(L"Segoe UI", 10);
            btnRemove->BackColor = Color::MistyRose;
            btnRemove->ForeColor = Color::DarkRed;
            btnRemove->Click += gcnew System::EventHandler(this, &WhitelistForm::btnRemove_Click);

            this->Controls->Add(lblTitle);
            this->Controls->Add(listBoxFiles);
            this->Controls->Add(btnRemove);

            LoadWhitelist();
        }

    private:
        void LoadWhitelist()
        {
            listBoxFiles->Items->Clear();
            try {
                Microsoft::Win32::RegistryKey^ key = Microsoft::Win32::Registry::LocalMachine->OpenSubKey("SOFTWARE\\EmberAV\\Exclusions");
                if (key != nullptr) {
                    array<String^>^ valueNames = key->GetValueNames();
                    for each (String ^ name in valueNames) {
                        listBoxFiles->Items->Add(name);
                    }
                    key->Close();
                }
            }
            catch (...) {}
        }

        void btnRemove_Click(System::Object^ sender, System::EventArgs^ e)
        {
            if (listBoxFiles->SelectedIndex == -1) {
                MessageBox::Show(L"Выберите файл для удаления из белого списка.", L"Внимание", MessageBoxButtons::OK, MessageBoxIcon::Warning);
                return;
            }

            String^ selectedPath = listBoxFiles->SelectedItem->ToString();

            if (MessageBox::Show(L"Удалить файл из исключений?\nПри следующем запуске он будет просканирован антивирусом.", L"Удаление", MessageBoxButtons::YesNo, MessageBoxIcon::Question) == System::Windows::Forms::DialogResult::Yes) {
                try {
                    Microsoft::Win32::RegistryKey^ key = Microsoft::Win32::Registry::LocalMachine->OpenSubKey("SOFTWARE\\EmberAV\\Exclusions", true);
                    if (key != nullptr) {
                        key->DeleteValue(selectedPath, false);
                        key->Close();
                        LoadWhitelist();
                        MessageBox::Show(L"Файл удален из белого списка.", L"Успех", MessageBoxButtons::OK, MessageBoxIcon::Information);
                    }
                }
                catch (Exception^ ex) {
                    MessageBox::Show(L"Ошибка удаления: " + ex->Message + L"\nЗапустите GUI от имени Администратора.", L"Ошибка", MessageBoxButtons::OK, MessageBoxIcon::Error);
                }
            }
        }
    };

    public ref class QuarantineForm : public System::Windows::Forms::Form
    {
    private:
        System::Windows::Forms::ListBox^ listBoxFiles;
        System::Windows::Forms::Button^ btnRestore;
        System::Windows::Forms::Button^ btnDelete;
        System::Windows::Forms::Label^ lblTitle;

    public:
        QuarantineForm()
        {
            this->Text = L"Управление карантином";
            this->Size = System::Drawing::Size(600, 400);
            this->StartPosition = FormStartPosition::CenterParent;
            this->FormBorderStyle = System::Windows::Forms::FormBorderStyle::FixedDialog;
            this->MaximizeBox = false;
            this->MinimizeBox = false;
            this->BackColor = Color::White;

            lblTitle = gcnew System::Windows::Forms::Label();
            lblTitle->Text = L"Изолированные файлы (Карантин)";
            lblTitle->Font = gcnew System::Drawing::Font(L"Segoe UI Semibold", 14);
            lblTitle->Location = System::Drawing::Point(20, 20);
            lblTitle->AutoSize = true;

            listBoxFiles = gcnew System::Windows::Forms::ListBox();
            listBoxFiles->Location = System::Drawing::Point(25, 60);
            listBoxFiles->Size = System::Drawing::Size(530, 240);
            listBoxFiles->Font = gcnew System::Drawing::Font(L"Segoe UI", 10);

            btnRestore = gcnew System::Windows::Forms::Button();
            btnRestore->Text = L"Восстановить файл";
            btnRestore->Location = System::Drawing::Point(25, 310);
            btnRestore->Size = System::Drawing::Size(200, 40);
            btnRestore->Font = gcnew System::Drawing::Font(L"Segoe UI", 10);
            btnRestore->BackColor = Color::WhiteSmoke;
            btnRestore->Click += gcnew System::EventHandler(this, &QuarantineForm::btnRestore_Click);

            btnDelete = gcnew System::Windows::Forms::Button();
            btnDelete->Text = L"Удалить навсегда";
            btnDelete->Location = System::Drawing::Point(355, 310);
            btnDelete->Size = System::Drawing::Size(200, 40);
            btnDelete->Font = gcnew System::Drawing::Font(L"Segoe UI", 10);
            btnDelete->BackColor = Color::MistyRose;
            btnDelete->ForeColor = Color::DarkRed;
            btnDelete->Click += gcnew System::EventHandler(this, &QuarantineForm::btnDelete_Click);

            this->Controls->Add(lblTitle);
            this->Controls->Add(listBoxFiles);
            this->Controls->Add(btnRestore);
            this->Controls->Add(btnDelete);

            LoadQuarantineFiles();
        }

    private:
        void LoadQuarantineFiles()
        {
            listBoxFiles->Items->Clear();
            String^ quarantineDir = "C:\\AV_Quarantine";

            if (!Directory::Exists(quarantineDir)) return;

            array<String^>^ metaFiles = Directory::GetFiles(quarantineDir, "*.meta");
            for each (String ^ metaFile in metaFiles)
            {
                try {
                    String^ originalPath = File::ReadAllText(metaFile);
                    listBoxFiles->Items->Add(originalPath);
                }
                catch (...) {}
            }
        }

        void btnRestore_Click(System::Object^ sender, System::EventArgs^ e)
        {
            if (listBoxFiles->SelectedIndex == -1) {
                MessageBox::Show(L"Выберите файл для восстановления.", L"Карантин", MessageBoxButtons::OK, MessageBoxIcon::Warning);
                return;
            }

            String^ originalPath = listBoxFiles->SelectedItem->ToString();
            String^ fileName = Path::GetFileName(originalPath);
            String^ lockedFile = "C:\\AV_Quarantine\\" + fileName + ".locked";
            String^ metaFile = "C:\\AV_Quarantine\\" + fileName + ".meta";

            RegistryKey^ key = Registry::LocalMachine->CreateSubKey("SOFTWARE\\EmberAV\\Exclusions");
            if (key != nullptr) {
                key->SetValue(originalPath, "");
                key->Close();
            }

            if (File::Exists(lockedFile)) {
                try {
                    String^ destDir = Path::GetDirectoryName(originalPath);
                    if (!Directory::Exists(destDir)) {
                        Directory::CreateDirectory(destDir);
                    }

                    File::Move(lockedFile, originalPath);
                    File::Delete(metaFile);
                    MessageBox::Show(L"Файл успешно восстановлен:\n" + originalPath, L"Успех", MessageBoxButtons::OK, MessageBoxIcon::Information);
                    LoadQuarantineFiles();
                }
                catch (Exception^ ex) {
                    MessageBox::Show(L"Ошибка восстановления:\n" + ex->Message, L"Ошибка", MessageBoxButtons::OK, MessageBoxIcon::Error);
                }
            }
            else {
                MessageBox::Show(L"Сам файл вируса не найден (возможно был удален).", L"Ошибка", MessageBoxButtons::OK, MessageBoxIcon::Error);
            }
        }

        void btnDelete_Click(System::Object^ sender, System::EventArgs^ e)
        {
            if (listBoxFiles->SelectedIndex == -1) return;

            String^ originalPath = listBoxFiles->SelectedItem->ToString();
            String^ fileName = Path::GetFileName(originalPath);
            String^ lockedFile = "C:\\AV_Quarantine\\" + fileName + ".locked";
            String^ metaFile = "C:\\AV_Quarantine\\" + fileName + ".meta";

            if (MessageBox::Show(L"Вы уверены, что хотите навсегда удалить этот файл?", L"Удаление", MessageBoxButtons::YesNo, MessageBoxIcon::Warning) == System::Windows::Forms::DialogResult::Yes) {
                try {
                    if (File::Exists(lockedFile)) File::Delete(lockedFile);
                    if (File::Exists(metaFile)) File::Delete(metaFile);
                    LoadQuarantineFiles();
                }
                catch (...) {}
            }
        }
    };


    public ref class MyForm : public System::Windows::Forms::Form
    {
    public:
        MyForm(void) {
            InitializeComponent();
        }

    protected:
        ~MyForm() {
            if (components) delete components;
        }

    private:
        System::ComponentModel::Container^ components;

        System::Windows::Forms::Panel^ topPanel;
        System::Windows::Forms::Panel^ statusIconPanel;
        System::Windows::Forms::Label^ statusIconLabel;
        System::Windows::Forms::Label^ titleLabel;
        System::Windows::Forms::Label^ subtitleLabel;
        System::Windows::Forms::Button^ btnDetails;
        System::Windows::Forms::Button^ btnScan;
        System::Windows::Forms::Button^ btnQuarantine;
        System::Windows::Forms::Button^ btnReports;
        System::Windows::Forms::Button^ btnWhitelist;
        System::Windows::Forms::Panel^ dividerPanel;

        String^ lastScanResult = L"С момента запуска программы ручное сканирование не проводилось.";

        static bool SendToScanUser(const std::string& path, bool& isThreat) {
            char pipeName[] = "\\\\.\\pipe\\EdrGUIPipe";
            BYTE reply;
            DWORD bytesRead;
            BOOL success = CallNamedPipeA(
                pipeName,
                (LPVOID)path.c_str(),
                (DWORD)path.length(),
                &reply,
                1,
                &bytesRead,
                5000);
            if (success) {
                isThreat = (reply == 1);
                return true;
            }
            return false;
        }

        
        void PerformFolderScan(Object^ obj) {
            String^ folderPath = safe_cast<String^>(obj);
            std::string nativeFolder = msclr::interop::marshal_as<std::string>(folderPath);

            std::vector<std::string> filesToScan;
            WIN32_FIND_DATAA findData;
            std::string searchPath = nativeFolder + "\\*.*";
            HANDLE hFind = FindFirstFileA(searchPath.c_str(), &findData);

            if (hFind == INVALID_HANDLE_VALUE) {
                this->Invoke(gcnew Action<int, int, String^>(this, &MyForm::OnFolderScanComplete), 0, 0, "");
                return;
            }

            do {
                if (!(findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    std::string fileName = findData.cFileName;
                    size_t len = fileName.size();
                    if ((len >= 4 && _stricmp(fileName.c_str() + len - 4, ".exe") == 0) ||
                        (len >= 4 && _stricmp(fileName.c_str() + len - 4, ".dll") == 0)) {
                        filesToScan.push_back(nativeFolder + "\\" + fileName);
                    }
                }
            } while (FindNextFileA(hFind, &findData));
            FindClose(hFind);

            int total = (int)filesToScan.size();
            int checked = 0;
            int threatsFound = 0;
            std::vector<std::string> threatsList;

            for (const auto& filePath : filesToScan) {
                checked++;
                this->Invoke(gcnew Action<int, int>(this, &MyForm::UpdateScanProgress), checked, total);

                bool isThreat = false;

                bool success = SendToScanUser(filePath, isThreat);

                if (success && isThreat) {
                    threatsFound++;
                    threatsList.push_back(filePath);
 
                }
            }

            String^ threatDetails = "";
            for (const auto& t : threatsList) {
                threatDetails += msclr::interop::marshal_as<String^>(t) + "\n";
            }

            this->Invoke(gcnew Action<int, int, String^>(this, &MyForm::OnFolderScanComplete),
                threatsFound, total, threatDetails);
        }

        void PerformFolderScanStub(Object^ obj) {
            PerformFolderScan(obj);
        }

        void UpdateScanProgress(int checked, int total) {
            subtitleLabel->Text = String::Format("Проверено {0} из {1} файлов", checked, total);
            Application::DoEvents();
        }

        void OnFolderScanComplete(int threats, int total, String^ threatDetails) {
            btnScan->Enabled = true;

            lastScanResult = String::Format(L"Дата и время: {0}{1}Всего проверено файлов: {2}{1}Обнаружено угроз: {3}{1}{1}Детали угроз:{1}{4}",
                DateTime::Now.ToString("dd.MM.yyyy HH:mm:ss"),
                Environment::NewLine,
                total,
                threats,
                String::IsNullOrEmpty(threatDetails) ? L"Угроз не обнаружено." : threatDetails);

            if (threats > 0) {
                statusIconPanel->BackColor = Color::Crimson;
                statusIconLabel->Text = L"✕";
                titleLabel->Text = L"Обнаружены угрозы!";
                subtitleLabel->Text = String::Format("Проверено {0} файлов, угроз: {1}", total, threats);
                MessageBox::Show(L"Внимание! Следующие файлы классифицированы как угроза:\n\n" + threatDetails, L"Результат сканирования",
                    MessageBoxButtons::OK, MessageBoxIcon::Warning);
            }
            else {
                statusIconPanel->BackColor = Color::FromArgb(0, 168, 107);
                statusIconLabel->Text = L"✓";
                titleLabel->Text = L"Система защищена";
                subtitleLabel->Text = String::Format("Проверено {0} файлов, угроз не найдено", total);
                MessageBox::Show(L"Угроз не обнаружено.", L"Результат сканирования",
                    MessageBoxButtons::OK, MessageBoxIcon::Information);
            }
        }

#pragma region Windows Form Designer generated code
        void InitializeComponent(void) {
            this->topPanel = (gcnew System::Windows::Forms::Panel());
            this->statusIconPanel = (gcnew System::Windows::Forms::Panel());
            this->statusIconLabel = (gcnew System::Windows::Forms::Label());
            this->titleLabel = (gcnew System::Windows::Forms::Label());
            this->subtitleLabel = (gcnew System::Windows::Forms::Label());
            this->btnDetails = (gcnew System::Windows::Forms::Button());
            this->dividerPanel = (gcnew System::Windows::Forms::Panel());
            this->btnScan = (gcnew System::Windows::Forms::Button());
            this->btnQuarantine = (gcnew System::Windows::Forms::Button());
            this->btnReports = (gcnew System::Windows::Forms::Button());
            this->btnWhitelist = (gcnew System::Windows::Forms::Button());

            this->topPanel->SuspendLayout();
            this->statusIconPanel->SuspendLayout();
            this->SuspendLayout();

            // MAIN FORM
            this->AutoScaleDimensions = System::Drawing::SizeF(120, 120);
            this->AutoScaleMode = System::Windows::Forms::AutoScaleMode::Dpi;
            this->BackColor = System::Drawing::Color::FromArgb(245, 246, 247);
            this->ClientSize = System::Drawing::Size(1100, 700);
            this->FormBorderStyle = System::Windows::Forms::FormBorderStyle::FixedSingle;
            this->MaximizeBox = false;
            this->Name = L"MyForm";
            this->StartPosition = System::Windows::Forms::FormStartPosition::CenterScreen;
            this->Text = L"AI Endpoint Security";
            this->ShowIcon = false;

            // TOP PANEL
            this->topPanel->BackColor = System::Drawing::Color::White;
            this->topPanel->Controls->Add(this->statusIconPanel);
            this->topPanel->Controls->Add(this->titleLabel);
            this->topPanel->Controls->Add(this->subtitleLabel);
            this->topPanel->Controls->Add(this->btnDetails);
            this->topPanel->Dock = System::Windows::Forms::DockStyle::Top;
            this->topPanel->Location = System::Drawing::Point(0, 0);
            this->topPanel->Size = System::Drawing::Size(1100, 220);

            // DIVIDER
            this->dividerPanel->BackColor = System::Drawing::Color::FromArgb(220, 220, 220);
            this->dividerPanel->Dock = System::Windows::Forms::DockStyle::Top;
            this->dividerPanel->Location = System::Drawing::Point(0, 220);
            this->dividerPanel->Size = System::Drawing::Size(1100, 1);

            // STATUS ICON
            this->statusIconPanel->BackColor = System::Drawing::Color::FromArgb(0, 168, 107);
            this->statusIconPanel->Controls->Add(this->statusIconLabel);
            this->statusIconPanel->Location = System::Drawing::Point(60, 40);
            this->statusIconPanel->Size = System::Drawing::Size(160, 140);
            this->statusIconLabel->AutoSize = false;
            this->statusIconLabel->Dock = System::Windows::Forms::DockStyle::Fill;
            this->statusIconLabel->Font = (gcnew System::Drawing::Font(L"Segoe UI", 50, System::Drawing::FontStyle::Bold));
            this->statusIconLabel->ForeColor = System::Drawing::Color::White;
            this->statusIconLabel->Text = L"✓";
            this->statusIconLabel->TextAlign = System::Drawing::ContentAlignment::MiddleCenter;

            // TITLE
            this->titleLabel->AutoSize = true;
            this->titleLabel->Font = (gcnew System::Drawing::Font(L"Segoe UI Semibold", 22, System::Drawing::FontStyle::Bold));
            this->titleLabel->ForeColor = System::Drawing::Color::FromArgb(40, 40, 40);
            this->titleLabel->Location = System::Drawing::Point(250, 60);
            this->titleLabel->Text = L"Защита компьютера активна";

            // SUBTITLE
            this->subtitleLabel->AutoSize = true;
            this->subtitleLabel->Font = (gcnew System::Drawing::Font(L"Segoe UI", 12));
            this->subtitleLabel->ForeColor = System::Drawing::Color::Gray;
            this->subtitleLabel->Location = System::Drawing::Point(255, 115);
            this->subtitleLabel->Text = L"Система под защитой ML-модуля и драйвера ядра";

            // BTN DETAILS
            this->btnDetails->BackColor = System::Drawing::Color::White;
            this->btnDetails->FlatAppearance->BorderColor = System::Drawing::Color::Silver;
            this->btnDetails->FlatStyle = System::Windows::Forms::FlatStyle::Flat;
            this->btnDetails->Font = (gcnew System::Drawing::Font(L"Segoe UI", 11, System::Drawing::FontStyle::Bold));
            this->btnDetails->ForeColor = System::Drawing::Color::FromArgb(0, 168, 107);
            this->btnDetails->Location = System::Drawing::Point(860, 65);
            this->btnDetails->Size = System::Drawing::Size(180, 45);
            this->btnDetails->Text = L"Подробнее";
            this->btnDetails->Cursor = System::Windows::Forms::Cursors::Hand;
            this->btnDetails->Click += gcnew System::EventHandler(this, &MyForm::btnDetails_Click);

            // BUTTONS
            System::Drawing::Font^ tileFont = (gcnew System::Drawing::Font(L"Segoe UI Semibold", 14));
            System::Drawing::Color tileColor = System::Drawing::Color::White;
            System::Drawing::Color borderColor = System::Drawing::Color::FromArgb(210, 210, 210);

            this->btnScan->BackColor = tileColor;
            this->btnScan->FlatAppearance->BorderColor = borderColor;
            this->btnScan->FlatStyle = System::Windows::Forms::FlatStyle::Flat;
            this->btnScan->Font = tileFont;
            this->btnScan->ForeColor = System::Drawing::Color::FromArgb(50, 50, 50);
            this->btnScan->Location = System::Drawing::Point(60, 270);
            this->btnScan->Size = System::Drawing::Size(470, 180);
            this->btnScan->Text = L"🔍\n\nПроверка папки";
            this->btnScan->TextAlign = System::Drawing::ContentAlignment::MiddleCenter;
            this->btnScan->Cursor = System::Windows::Forms::Cursors::Hand;
            this->btnScan->Click += gcnew System::EventHandler(this, &MyForm::btnScan_Click);

            this->btnQuarantine->BackColor = tileColor;
            this->btnQuarantine->FlatAppearance->BorderColor = borderColor;
            this->btnQuarantine->FlatStyle = System::Windows::Forms::FlatStyle::Flat;
            this->btnQuarantine->Font = tileFont;
            this->btnQuarantine->ForeColor = System::Drawing::Color::FromArgb(50, 50, 50);
            this->btnQuarantine->Location = System::Drawing::Point(560, 270);
            this->btnQuarantine->Size = System::Drawing::Size(480, 180);
            this->btnQuarantine->Text = L"⚠︎\n\nУправление карантином";
            this->btnQuarantine->TextAlign = System::Drawing::ContentAlignment::MiddleCenter;
            this->btnQuarantine->Cursor = System::Windows::Forms::Cursors::Hand;
            this->btnQuarantine->Click += gcnew System::EventHandler(this, &MyForm::btnQuarantine_Click);

            this->btnReports->BackColor = tileColor;
            this->btnReports->FlatAppearance->BorderColor = borderColor;
            this->btnReports->FlatStyle = System::Windows::Forms::FlatStyle::Flat;
            this->btnReports->Font = tileFont;
            this->btnReports->ForeColor = System::Drawing::Color::FromArgb(50, 50, 50);
            this->btnReports->Location = System::Drawing::Point(60, 480);
            this->btnReports->Size = System::Drawing::Size(470, 180);
            this->btnReports->Text = L"📊\n\nОтчеты защиты";
            this->btnReports->TextAlign = System::Drawing::ContentAlignment::MiddleCenter;
            this->btnReports->Cursor = System::Windows::Forms::Cursors::Hand;
            this->btnReports->Click += gcnew System::EventHandler(this, &MyForm::btnReports_Click);

            this->btnWhitelist->BackColor = tileColor;
            this->btnWhitelist->FlatAppearance->BorderColor = borderColor;
            this->btnWhitelist->FlatStyle = System::Windows::Forms::FlatStyle::Flat;
            this->btnWhitelist->Font = tileFont;
            this->btnWhitelist->ForeColor = System::Drawing::Color::FromArgb(50, 50, 50);
            this->btnWhitelist->Location = System::Drawing::Point(560, 480);
            this->btnWhitelist->Size = System::Drawing::Size(480, 180);
            this->btnWhitelist->Text = L"🛡\n\nБелый список";
            this->btnWhitelist->TextAlign = System::Drawing::ContentAlignment::MiddleCenter;
            this->btnWhitelist->Cursor = System::Windows::Forms::Cursors::Hand;
            this->btnWhitelist->Click += gcnew System::EventHandler(this, &MyForm::btnWhitelist_Click);

            this->Controls->Add(this->dividerPanel);
            this->Controls->Add(this->topPanel);
            this->Controls->Add(this->btnScan);
            this->Controls->Add(this->btnQuarantine);
            this->Controls->Add(this->btnReports);
            this->Controls->Add(this->btnWhitelist);

            this->topPanel->ResumeLayout(false);
            this->topPanel->PerformLayout();
            this->statusIconPanel->ResumeLayout(false);
            this->ResumeLayout(false);
        }
#pragma endregion


        System::Void btnScan_Click(System::Object^ sender, System::EventArgs^ e) {
            FolderBrowserDialog^ fbd = gcnew FolderBrowserDialog();
            fbd->Description = L"Выберите папку для проверки на вирусы";
            fbd->ShowNewFolderButton = false;

            if (fbd->ShowDialog() == System::Windows::Forms::DialogResult::OK) {
                String^ folderPath = fbd->SelectedPath;
                titleLabel->Text = L"Сканирование папки...";
                subtitleLabel->Text = L"Сбор списка исполняемых файлов...";
                statusIconPanel->BackColor = Color::DarkOrange;
                statusIconLabel->Text = L"⌛";
                btnScan->Enabled = false;
                Application::DoEvents();

                Thread^ thread = gcnew Thread(gcnew ParameterizedThreadStart(this, &MyForm::PerformFolderScanStub));
                thread->IsBackground = true;
                thread->Start(folderPath);
            }
        }

        System::Void btnQuarantine_Click(System::Object^ sender, System::EventArgs^ e) {
            QuarantineForm^ qForm = gcnew QuarantineForm();
            qForm->ShowDialog(this);
        }

        System::Void btnReports_Click(System::Object^ sender, System::EventArgs^ e) {
            ReportsForm^ rForm = gcnew ReportsForm();
            rForm->ShowDialog(this);
        }

        System::Void btnWhitelist_Click(System::Object^ sender, System::EventArgs^ e) {
            WhitelistForm^ wForm = gcnew WhitelistForm();
            wForm->ShowDialog(this);
        }

        System::Void btnDetails_Click(System::Object^ sender, System::EventArgs^ e) {
            DetailsForm^ dForm = gcnew DetailsForm(lastScanResult);
            dForm->ShowDialog(this);
        }
    };
}