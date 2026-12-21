using System;
using System.Windows.Forms;
using Cybersecure.Services;

namespace Cybersecure
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            try
            {
                protectionService.initDatabase();
            }
            catch (Exception ex)
            {
                MessageBox.Show("Błąd przygotowania bazy danych: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            bool logoutRequested = true;

            while (logoutRequested)
            {
                logoutRequested = false;

                using (var loginForm = new LoginForm())
                {
                    if (loginForm.ShowDialog() == DialogResult.OK && loginForm.IsAuthenticated)
                    {
                        int userId = loginForm.LoggedInUserId;
                        string permissions = loginForm.LoggedInPermissions;

                        if (loginForm.IsFirstLogin)
                        {
                            MessageBox.Show("Twoje hasło wymaga zmiany przed kontynuowaniem pracy.", "Bezpieczeństwo", MessageBoxButtons.OK, MessageBoxIcon.Information);

                            using (var changePasswordForm = new ChangePasswordForm(userId))
                            {
                                if (changePasswordForm.ShowDialog() != DialogResult.OK)
                                {
                                    auditService.log(auditService.currentUser, "wylogowanie", "Przerwano wymaganą zmianę hasła", true);
                                    return;
                                }
                            }
                        }

                        bool isAdmin = !string.IsNullOrEmpty(permissions) &&
                                       permissions.IndexOf("admin", StringComparison.OrdinalIgnoreCase) >= 0;
                        bool isAuditor = !string.IsNullOrEmpty(permissions) &&
                                         permissions.IndexOf("audit", StringComparison.OrdinalIgnoreCase) >= 0;

                        Form mainForm;
                        if (isAdmin)
                        {
                            mainForm = new AdminPanelForm();
                        }
                        else if (isAuditor)
                        {
                            mainForm = new AuditLogForm(false);
                        }
                        else
                        {
                            mainForm = new MainForm();
                        }

                        Application.Run(mainForm);

                        bool isLogout = mainForm.DialogResult == DialogResult.Retry;
                        auditService.log(auditService.currentUser, "wylogowanie", isLogout ? "Wylogowanie użytkownika lub wygaśnięcie sesji" : "Zamknięcie aplikacji", true);

                        if (isLogout)
                        {
                            logoutRequested = true;
                        }
                    }
                }
            }
        }
    }
}