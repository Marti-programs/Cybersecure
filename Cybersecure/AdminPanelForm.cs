using Cybersecure.Services;
using System;
using System.Data;
using System.Data.SqlClient;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace Cybersecure
{
    public class ActivityFilter : IMessageFilter
    {
        public event Action OnUserActivity;

        private const int WM_MOUSEMOVE = 0x0200;
        private const int WM_KEYDOWN = 0x0100;
        private const int WM_LBUTTONDOWN = 0x0201;

        public bool PreFilterMessage(ref Message m)
        {
            if (m.Msg == WM_MOUSEMOVE || m.Msg == WM_KEYDOWN || m.Msg == WM_LBUTTONDOWN)
            {
                OnUserActivity?.Invoke();
            }
            return false;
        }
    }

    public partial class AdminPanelForm : Form
    {
        private string connectionString = @"Server=(localdb)\mssqllocaldb;Database=Cybersecure;Trusted_Connection=True;";


        private System.Windows.Forms.Timer inactivityTimer;
        private int sessionTimeoutMinutes = 15;
        private int idleSecondsCounter = 0;
        private ActivityFilter _activityFilter;
        private readonly TextBox txtMaxAttempts = new TextBox();
        private readonly Label lblAlerts = new Label();
        private readonly ListBox lstAlerts = new ListBox();
        private readonly System.Windows.Forms.Timer alertTimer = new System.Windows.Forms.Timer { Interval = 5000 };
        private string savedSettings = string.Empty;

        public AdminPanelForm()
        {
            InitializeComponent();
            initSecurityControls();
            LoadRolesIntoComboBox();
            LoadUsers();
            LoadSystemSettings();
            InitInactivityTimer();
            loadAlerts();
            alertTimer.Tick += (s, e) => loadAlerts();
            alertTimer.Start();
        }

        private void initSecurityControls()
        {
            var lblMaxAttempts = new Label
            {
                Text = "Limit błędnych logowań:",
                AutoSize = true,
                Location = new Point(txtSessionTimeout.Left, txtSessionTimeout.Bottom + 8)
            };
            groupBoxSettings.Controls.Add(lblMaxAttempts);

            txtMaxAttempts.Location = new Point(txtSessionTimeout.Left, lblMaxAttempts.Top + 20);
            txtMaxAttempts.Width = txtSessionTimeout.Width;
            groupBoxSettings.Controls.Add(txtMaxAttempts);

            btnSaveSettings.Top = txtMaxAttempts.Bottom + 10;
            groupBoxSettings.Height = btnSaveSettings.Bottom + 10;

            var btnEvents = new Button
            {
                Text = "Dziennik zdarzeń",
                Location = new Point(groupBoxSettings.Left, groupBoxSettings.Bottom + 8),
                Size = new Size(groupBoxSettings.Width, btnLogout.Height)
            };
            btnEvents.Click += btnEvents_Click;
            Controls.Add(btnEvents);

            var btnChangeRole = new Button
            {
                Text = "Zmień rolę",
                Location = new Point(btnDeleteUser.Right + 6, btnDeleteUser.Top),
                Size = btnDeleteUser.Size
            };
            btnChangeRole.Click += btnChangeRole_Click;
            Controls.Add(btnChangeRole);

            lblAlerts.AutoSize = true;
            lblAlerts.Location = new Point(dgvUsers.Left, btnLogout.Bottom + 10);
            Controls.Add(lblAlerts);

            lstAlerts.Location = new Point(dgvUsers.Left, btnLogout.Bottom + 32);
            lstAlerts.Size = new Size(dgvUsers.Width, 110);
            lstAlerts.HorizontalScrollbar = true;
            lstAlerts.ForeColor = Color.DarkRed;
            Controls.Add(lstAlerts);

            ClientSize = new Size(ClientSize.Width, Math.Max(btnEvents.Bottom, lstAlerts.Bottom) + 10);
        }

        private void btnEvents_Click(object sender, EventArgs e)
        {
            using (var form = new AuditLogForm(true))
            {
                form.ShowDialog(this);
            }
            loadAlerts();
        }

        private void loadAlerts()
        {
            try
            {
                var table = new DataTable();
                using (SqlDataAdapter adapter = new SqlDataAdapter("SELECT TOP 100 EventDate, Username, Description FROM [AuditLog] WHERE Action IN ('alertLogowania', 'alertHasla') ORDER BY Id DESC", connectionString))
                {
                    adapter.Fill(table);
                }

                var alerts = table.Rows.Cast<DataRow>()
                    .Select(r => $"{(DateTime)r["EventDate"]:yyyy-MM-dd HH:mm:ss} | {r["Username"]} | {r["Description"]}")
                    .ToArray();

                if (!alerts.SequenceEqual(lstAlerts.Items.Cast<string>()))
                {
                    lstAlerts.Items.Clear();
                    lstAlerts.Items.AddRange(alerts);
                }

                lblAlerts.ForeColor = alerts.Length > 0 ? Color.Red : Color.Black;
                lblAlerts.Text = alerts.Length > 0 ? "UWAGA! Alerty bezpieczeństwa: " + alerts.Length : "Brak alertów bezpieczeństwa";
            }
            catch (SqlException ex)
            {
                lblAlerts.ForeColor = Color.Red;
                lblAlerts.Text = "Błąd ładowania alertów: " + ex.Message;
            }
        }

        private void logAdmin(string action, string description, bool success)
        {
            auditService.log(auditService.currentUser, action, description, success);
        }

        private bool isOwnAccount(string username, string operation)
        {
            if (!string.Equals(username, auditService.currentUser, StringComparison.OrdinalIgnoreCase)) return false;

            logAdmin("odmowaDostepu", "Odmowa operacji na własnym koncie: " + operation, false);
            MessageBox.Show("Nie można wykonać tej operacji na własnym koncie.", "Odmowa dostępu", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return true;
        }

        private string getSettingsText()
        {
            return $"polityka={chkPolicyEnabled.Checked}, levenshtein={chkRequireLevenshtein.Checked}, ważność={txtExpiryDays.Text}, bezczynność={txtSessionTimeout.Text}, limit={txtMaxAttempts.Text}";
        }

        private void InitInactivityTimer()
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    string query = "SELECT SessionTimeoutMinutes FROM [SystemSettings] WHERE Id = 1";
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        var result = cmd.ExecuteScalar();
                        if (result != null && result != DBNull.Value)
                        {
                            sessionTimeoutMinutes = Convert.ToInt32(result);
                        }
                    }
                }
            }
            catch { }

            inactivityTimer = new System.Windows.Forms.Timer();
            inactivityTimer.Interval = 1000;
            inactivityTimer.Tick += InactivityTimer_Tick;
            inactivityTimer.Start();

            _activityFilter = new ActivityFilter();
            _activityFilter.OnUserActivity += ResetIdleTimer;
            Application.AddMessageFilter(_activityFilter);
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            inactivityTimer.Dispose();
            alertTimer.Dispose();
            if (_activityFilter != null)
            {
                Application.RemoveMessageFilter(_activityFilter);
            }
            base.OnFormClosed(e);
        }

        private void ResetIdleTimer()
        {
            idleSecondsCounter = 0;
        }

        private void InactivityTimer_Tick(object sender, EventArgs e)
        {
            idleSecondsCounter++;
            int timeoutLimitSeconds = sessionTimeoutMinutes * 60;

            if (idleSecondsCounter >= timeoutLimitSeconds)
            {
                inactivityTimer.Stop();

                MessageBox.Show("Twoja sesja wygasła z powodu bezczynności.", "Wylogowanie automatyczne", MessageBoxButtons.OK, MessageBoxIcon.Warning);

                this.DialogResult = DialogResult.Retry;
                this.Close();
            }
        }

        private void LoadRolesIntoComboBox()
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    string query = "SELECT Id, RoleName FROM [Roles]";
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        using (SqlDataAdapter adapter = new SqlDataAdapter(cmd))
                        {
                            DataTable dt = new DataTable();
                            adapter.Fill(dt);

                            cmbRole.DataSource = dt;
                            cmbRole.DisplayMember = "RoleName";
                            cmbRole.ValueMember = "Id";
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Błąd ładowania ról: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void LoadUsers()
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    string query = @"SELECT u.Id, u.Username, r.RoleName AS Role, u.IsBlocked, u.IsFirstLogin, u.TempPasswordExpiry, u.PasswordNeverExpires, u.FailedAttempts, u.LockoutEnd 
                                   FROM [Users] u 
                                   JOIN [Roles] r ON u.RoleId = r.Id";

                    using (SqlDataAdapter adapter = new SqlDataAdapter(query, conn))
                    {
                        DataTable dt = new DataTable();
                        adapter.Fill(dt);
                        dgvUsers.DataSource = dt;
                    }
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Błąd ładowania użytkowników: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void LoadSystemSettings()
        {
            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    string query = "SELECT PolicyEnabled, RequireLevenshtein, ExpiryDays, SessionTimeoutMinutes, MaxLoginAttempts FROM [SystemSettings] WHERE Id = 1";
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        using (var reader = cmd.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                chkPolicyEnabled.Checked = reader.GetBoolean(0);
                                chkRequireLevenshtein.Checked = reader.GetBoolean(1);
                                txtExpiryDays.Text = reader.GetInt32(2).ToString();
                                txtSessionTimeout.Text = reader.GetInt32(3).ToString();
                                txtMaxAttempts.Text = reader.GetInt32(4).ToString();
                                savedSettings = getSettingsText();
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Błąd ładowania ustawień: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void btnAddUser_Click(object sender, EventArgs e)
        {
            string username = txtNewUsername.Text.Trim();

            if (string.IsNullOrEmpty(username) || cmbRole.SelectedValue == null)
            {
                MessageBox.Show("Podaj nazwę użytkownika i wybierz rolę!", "Ostrzeżenie", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            int selectedRoleId = Convert.ToInt32(cmbRole.SelectedValue);

            try
            {
                string tempPassword = SecurityService.GenerateTemporaryPassword();
                var (hash, salt) = SecurityService.HashPassword(tempPassword);

                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    string query = @"INSERT INTO [Users] (Username, PasswordHash, Salt, RoleId, IsBlocked, IsFirstLogin, PasswordChangedDate, TempPasswordExpiry, PasswordNeverExpires) 
                                   VALUES (@username, @hash, @salt, @roleId, 0, 1, GETDATE(), DATEADD(hour, 4, GETDATE()), 0)";

                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@username", username);
                        cmd.Parameters.AddWithValue("@hash", hash);
                        cmd.Parameters.AddWithValue("@salt", salt);
                        cmd.Parameters.AddWithValue("@roleId", selectedRoleId);
                        cmd.ExecuteNonQuery();
                    }
                }

                logAdmin("utworzenieUzytkownika", $"Utworzono użytkownika {username} z rolą {cmbRole.Text}", true);

                MessageBox.Show($"Użytkownik utworzony pomyślnie!\n\nHasło jednorazowe (12 znaków, ważne 4h):\n{tempPassword}",
                                "Sukces", MessageBoxButtons.OK, MessageBoxIcon.Information);

                txtNewUsername.Clear();
                LoadUsers();
            }
            catch (Exception ex)
            {
                logAdmin("utworzenieUzytkownika", $"Błąd tworzenia użytkownika {username}: {ex.Message}", false);
                MessageBox.Show("Błąd podczas dodawania użytkownika (login może być zajęty): " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void btnResetPassword_Click(object sender, EventArgs e)
        {
            if (dgvUsers.SelectedRows.Count == 0)
            {
                MessageBox.Show("Wybierz użytkownika z listy do resetu hasła!", "Ostrzeżenie", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            int userId = Convert.ToInt32(dgvUsers.SelectedRows[0].Cells["Id"].Value);
            string username = dgvUsers.SelectedRows[0].Cells["Username"].Value.ToString();

            var confirm = MessageBox.Show($"Czy na pewno chcesz zresetować hasło dla użytkownika {username}?", "Potwierdzenie", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (confirm == DialogResult.Yes)
            {
                try
                {
                    string tempPassword = SecurityService.GenerateTemporaryPassword();
                    var (hash, salt) = SecurityService.HashPassword(tempPassword);

                    using (SqlConnection conn = new SqlConnection(connectionString))
                    {
                        conn.Open();
                        string query = @"UPDATE [Users] 
                                       SET PasswordHash = @hash, 
                                           Salt = @salt, 
                                           IsFirstLogin = 1, 
                                           TempPasswordExpiry = DATEADD(hour, 4, GETDATE()) 
                                       WHERE Id = @id";

                        using (SqlCommand cmd = new SqlCommand(query, conn))
                        {
                            cmd.Parameters.AddWithValue("@hash", hash);
                            cmd.Parameters.AddWithValue("@salt", salt);
                            cmd.Parameters.AddWithValue("@id", userId);
                            cmd.ExecuteNonQuery();
                        }
                    }

                    logAdmin("resetHasla", "Zresetowano hasło użytkownika " + username, true);

                    MessageBox.Show($"Hasło zostało zresetowane!\n\nNowe hasło jednorazowe (12 znaków, ważne 4h):\n{tempPassword}",
                                    "Sukces", MessageBoxButtons.OK, MessageBoxIcon.Information);

                    LoadUsers();
                }
                catch (Exception ex)
                {
                    logAdmin("resetHasla", $"Błąd resetu hasła użytkownika {username}: {ex.Message}", false);
                    MessageBox.Show("Błąd podczas resetowania hasła: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void btnToggleBlock_Click(object sender, EventArgs e)
        {
            if (dgvUsers.SelectedRows.Count == 0) return;

            int userId = Convert.ToInt32(dgvUsers.SelectedRows[0].Cells["Id"].Value);
            string username = dgvUsers.SelectedRows[0].Cells["Username"].Value.ToString();
            bool currentBlocked = Convert.ToBoolean(dgvUsers.SelectedRows[0].Cells["IsBlocked"].Value);
            bool newBlockedState = !currentBlocked;
            string action = newBlockedState ? "blokowanieUzytkownika" : "odblokowanieUzytkownika";

            if (newBlockedState && isOwnAccount(username, "blokowanie")) return;

            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    string query = "UPDATE [Users] SET IsBlocked = @blocked, FailedAttempts = 0, LockoutEnd = NULL WHERE Id = @id";
                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@blocked", newBlockedState);
                        cmd.Parameters.AddWithValue("@id", userId);
                        cmd.ExecuteNonQuery();
                    }
                }
                logAdmin(action, (newBlockedState ? "Zablokowano" : "Odblokowano") + " użytkownika " + username, true);
                LoadUsers();
            }
            catch (Exception ex)
            {
                logAdmin(action, $"Błąd zmiany blokady użytkownika {username}: {ex.Message}", false);
                MessageBox.Show("Błąd zmiany statusu blokady: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void btnDeleteUser_Click(object sender, EventArgs e)
        {
            if (dgvUsers.SelectedRows.Count == 0) return;

            int userId = Convert.ToInt32(dgvUsers.SelectedRows[0].Cells["Id"].Value);
            string username = dgvUsers.SelectedRows[0].Cells["Username"].Value.ToString();

            if (isOwnAccount(username, "usuwanie")) return;

            var confirm = MessageBox.Show($"Czy na pewno chcesz usunąć użytkownika {username}?", "Potwierdzenie", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm == DialogResult.Yes)
            {
                try
                {
                    using (SqlConnection conn = new SqlConnection(connectionString))
                    {
                        conn.Open();
                        string query = "DELETE FROM [Users] WHERE Id = @id";
                        using (SqlCommand cmd = new SqlCommand(query, conn))
                        {
                            cmd.Parameters.AddWithValue("@id", userId);
                            cmd.ExecuteNonQuery();
                        }
                    }
                    logAdmin("usuniecieUzytkownika", "Usunięto użytkownika " + username, true);
                    LoadUsers();
                }
                catch (Exception ex)
                {
                    logAdmin("usuniecieUzytkownika", $"Błąd usuwania użytkownika {username}: {ex.Message}", false);
                    MessageBox.Show("Błąd usuwania użytkownika: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void btnChangeRole_Click(object sender, EventArgs e)
        {
            if (dgvUsers.SelectedRows.Count == 0 || cmbRole.SelectedValue == null) return;

            int userId = Convert.ToInt32(dgvUsers.SelectedRows[0].Cells["Id"].Value);
            string username = dgvUsers.SelectedRows[0].Cells["Username"].Value.ToString();
            string oldRole = dgvUsers.SelectedRows[0].Cells["Role"].Value.ToString();
            string newRole = cmbRole.Text;

            if (oldRole == newRole)
            {
                MessageBox.Show("Wybierz z listy ról inną rolę niż obecna.", "Ostrzeżenie", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (isOwnAccount(username, "zmiana roli")) return;

            var confirm = MessageBox.Show($"Czy zmienić rolę użytkownika {username} z {oldRole} na {newRole}?", "Potwierdzenie", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (confirm != DialogResult.Yes) return;

            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    using (SqlCommand cmd = new SqlCommand("UPDATE [Users] SET RoleId = @roleId WHERE Id = @id", conn))
                    {
                        cmd.Parameters.AddWithValue("@roleId", Convert.ToInt32(cmbRole.SelectedValue));
                        cmd.Parameters.AddWithValue("@id", userId);
                        cmd.ExecuteNonQuery();
                    }
                }
                logAdmin("zmianaRoli", $"Zmiana roli użytkownika {username}: {oldRole} -> {newRole}", true);
                LoadUsers();
            }
            catch (Exception ex)
            {
                logAdmin("zmianaRoli", $"Błąd zmiany roli użytkownika {username}: {ex.Message}", false);
                MessageBox.Show("Błąd zmiany roli: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void btnSaveSettings_Click(object sender, EventArgs e)
        {
            if (!int.TryParse(txtExpiryDays.Text, out int expiryDays) || !int.TryParse(txtSessionTimeout.Text, out int sessionTimeout))
            {
                logAdmin("zmianaUstawien", "Niepoprawna ważność hasła lub czas bezczynności", false);
                MessageBox.Show("Ważność hasła i czas bezczynności muszą być liczbami całkowitymi!", "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (!int.TryParse(txtMaxAttempts.Text, out int maxAttempts) || maxAttempts < 1)
            {
                logAdmin("zmianaUstawien", "Niepoprawny limit błędnych logowań", false);
                MessageBox.Show("Limit błędnych logowań musi być liczbą większą od zera!", "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();
                    string query = @"UPDATE [SystemSettings] 
                                   SET PolicyEnabled = @policy, 
                                       RequireLevenshtein = @levenshtein, 
                                       ExpiryDays = @expiry, 
                                       SessionTimeoutMinutes = @timeout,
                                       MaxLoginAttempts = @maxAttempts
                                   WHERE Id = 1";

                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@policy", chkPolicyEnabled.Checked);
                        cmd.Parameters.AddWithValue("@levenshtein", chkRequireLevenshtein.Checked);
                        cmd.Parameters.AddWithValue("@expiry", expiryDays);
                        cmd.Parameters.AddWithValue("@timeout", sessionTimeout);
                        cmd.Parameters.AddWithValue("@maxAttempts", maxAttempts);
                        cmd.ExecuteNonQuery();
                    }
                }

                sessionTimeoutMinutes = sessionTimeout;

                string newSettings = getSettingsText();
                logAdmin("zmianaUstawien", $"Przed: {savedSettings}; po: {newSettings}", true);
                savedSettings = newSettings;

                MessageBox.Show("Ustawienia systemowe zostały zapisane pomyślnie!", "Sukces", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                logAdmin("zmianaUstawien", "Błąd zapisu ustawień: " + ex.Message, false);
                MessageBox.Show("Błąd zapisu ustawień: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void btnLogout_Click(object sender, EventArgs e)
        {
            var confirm = MessageBox.Show("Czy na pewno chcesz się wylogować?", "Wylogowanie", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (confirm == DialogResult.Yes)
            {
                this.DialogResult = DialogResult.Retry;
                this.Close();
            }
        }
    }
}