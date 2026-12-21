using Cybersecure.Services;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Data;
using System.Data.SqlClient;
using System.Drawing;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Cybersecure
{
    public partial class ChangePasswordForm : Form
    {
        private readonly int _userId;
        private string connectionString = @"Server=(localdb)\mssqllocaldb;Database=Cybersecure;Trusted_Connection=True;";
        private readonly Button btnRecaptcha = new Button();
        private string recaptchaToken = string.Empty;

        public ChangePasswordForm(int userId)
        {
            InitializeComponent();
            _userId = userId;

            txtOldPassword.UseSystemPasswordChar = true;
            txtNewPassword.UseSystemPasswordChar = true;
            txtConfirmPassword.UseSystemPasswordChar = true;
            initRecaptcha();
        }

        private void initRecaptcha()
        {
            btnRecaptcha.Location = new Point(btnSave.Left, btnSave.Top);
            btnRecaptcha.Size = btnSave.Size;
            btnRecaptcha.Text = "Zweryfikuj reCAPTCHA";
            btnRecaptcha.TabIndex = 7;
            btnRecaptcha.Click += btnRecaptcha_Click;

            int shift = btnSave.Height + 8;
            btnSave.Top += shift;
            ClientSize = new Size(ClientSize.Width, ClientSize.Height + shift);
            Controls.Add(btnRecaptcha);
        }

        private async void btnRecaptcha_Click(object sender, EventArgs e)
        {
            btnRecaptcha.Enabled = false;
            btnRecaptcha.Text = "Oczekiwanie na przeglądarkę...";

            try
            {
                recaptchaToken = await protectionService.getRecaptchaToken();
            }
            catch (Exception ex)
            {
                lblError.Text = "Błąd reCAPTCHA: " + ex.Message;
            }

            bool hasToken = recaptchaToken != string.Empty;
            btnRecaptcha.Enabled = !hasToken;
            btnRecaptcha.Text = hasToken ? "reCAPTCHA rozwiązana" : "Zweryfikuj reCAPTCHA";
        }

        private async void btnSave_Click(object sender, EventArgs e)
        {
            string oldPassword = txtOldPassword.Text;
            string newPassword = txtNewPassword.Text;
            string confirmPassword = txtConfirmPassword.Text;

            if (string.IsNullOrEmpty(oldPassword) || string.IsNullOrEmpty(newPassword) || string.IsNullOrEmpty(confirmPassword))
            {
                lblError.Text = "Wypełnij wszystkie pola haseł.";
                return;
            }

            if (newPassword != confirmPassword)
            {
                auditService.log(auditService.currentUser, "zmianaHasla", "Podane nowe hasła nie są identyczne", false);
                lblError.Text = "Podane nowe hasła nie są identyczne.";
                txtConfirmPassword.Clear();
                txtConfirmPassword.Focus();
                return;
            }

            if (newPassword == oldPassword)
            {
                auditService.log(auditService.currentUser, "zmianaHasla", "Nowe hasło jest takie samo jak stare", false);
                lblError.Text = "Nowe hasło musi się różnić od starego hasła.";
                txtNewPassword.Clear();
                txtConfirmPassword.Clear();
                txtNewPassword.Focus();
                return;
            }

            btnSave.Enabled = false;

            try
            {
                string token = recaptchaToken;
                recaptchaToken = string.Empty;
                btnRecaptcha.Enabled = true;
                btnRecaptcha.Text = "Zweryfikuj reCAPTCHA";

                if (!await protectionService.verifyRecaptchaToken(token))
                {
                    auditService.log(auditService.currentUser, "zmianaHasla", "Brak poprawnego tokenu reCAPTCHA", false);
                    lblError.Text = "Brak poprawnego tokenu reCAPTCHA.";
                    return;
                }

                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();

                    string userQuery = "SELECT PasswordHash, Salt FROM [Users] WHERE Id = @userId";
                    string settingsQuery = "SELECT PolicyEnabled, RequireLevenshtein FROM [SystemSettings] WHERE Id = 1";

                    string storedHash = "";
                    string storedSalt = "";
                    bool policyEnabled = true;
                    bool requireLevenshtein = true;

                    using (SqlCommand cmd = new SqlCommand(userQuery, conn))
                    {
                        cmd.Parameters.AddWithValue("@userId", _userId);
                        using (var reader = cmd.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                storedHash = reader.GetString(0);
                                storedSalt = reader.GetString(1);
                            }
                        }
                    }

                    if (!SecurityService.VerifyPassword(oldPassword, storedHash, storedSalt))
                    {
                        auditService.log(auditService.currentUser, "zmianaHasla", "Niepoprawne stare hasło", false);
                        lblError.Text = "Stare hasło jest niepoprawne!";
                        txtOldPassword.Clear();
                        txtOldPassword.Focus();
                        return;
                    }

                    using (SqlCommand cmd = new SqlCommand(settingsQuery, conn))
                    {
                        using (var reader = cmd.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                policyEnabled = reader.GetBoolean(0);
                                requireLevenshtein = reader.GetBoolean(1);
                            }
                        }
                    }

                    var (isValid, errorMessage) = SecurityService.ValidatePasswordPolicy(newPassword, oldPassword, policyEnabled, requireLevenshtein);

                    if (!isValid)
                    {
                        auditService.log(auditService.currentUser, "zmianaHasla", "Naruszenie polityki haseł: " + errorMessage, false);
                        lblError.Text = errorMessage;
                        return;
                    }

                    var (newHash, newSalt) = SecurityService.HashPassword(newPassword);

                    string updateQuery = @"UPDATE [Users] 
                                           SET PasswordHash = @hash, 
                                               Salt = @salt, 
                                               IsFirstLogin = 0, 
                                               PasswordChangedDate = GETDATE(), 
                                               TempPasswordExpiry = DATEADD(day, 5, GETDATE())
                                           WHERE Id = @userId;";

                    using (SqlCommand cmd = new SqlCommand(updateQuery, conn))
                    {
                        cmd.Parameters.AddWithValue("@hash", newHash);
                        cmd.Parameters.AddWithValue("@salt", newSalt);
                        cmd.Parameters.AddWithValue("@userId", _userId);

                        cmd.ExecuteNonQuery();
                    }
                }

                auditService.log(auditService.currentUser, "zmianaHasla", "Hasło zostało zmienione", true);

                MessageBox.Show("Hasło zostało pomyślnie zmienione.", "Sukces", MessageBoxButtons.OK, MessageBoxIcon.Information);
                this.DialogResult = DialogResult.OK;
                this.Close();
            }
            catch (Exception ex)
            {
                auditService.log(auditService.currentUser, "zmianaHasla", "Błąd zapisu nowego hasła: " + ex.Message, false);
                MessageBox.Show("Błąd podczas zapisu nowego hasła: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                btnSave.Enabled = true;
            }
        }
    }
}