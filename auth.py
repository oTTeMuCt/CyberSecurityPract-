import bcrypt
import json
import os
import datetime
import tkinter as tk
from tkinter import messagebox, ttk
import tempfile
import shutil

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "secure_users.json")
LOG_FILE = os.path.join(BASE_DIR, "security_audit.log")

class SecurityManager:
    MAX_ATTEMPTS = 5
    LOCKOUT_DURATION = 900  

    def __init__(self):
        self.users = self._load_db()
        self.failed_attempts = {}

    def _load_db(self):
        if not os.path.exists(DB_FILE):
            return {}
        try:
            with open(DB_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError) as e:
            print(f" Ошибка загрузки БД: {e}")
            return {}

    def _save_db(self):
        try:
            dir_name = os.path.dirname(DB_FILE)
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', 
                                           dir=dir_name, delete=False) as tmp:
                json.dump(self.users, tmp, indent=4, ensure_ascii=False)
                tmp_path = tmp.name
            shutil.move(tmp_path, DB_FILE)
        except IOError as e:
            print(f"❌ Ошибка сохранения БД: {e}")

    def _hash(self, password):
        return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()

    def _check(self, password, hashed):
        try:
            return bcrypt.checkpw(password.encode(), hashed.encode())
        except Exception:
            return False

    def validate_password(self, password):
        if len(password) < 8:
            return False, "Минимум 8 символов"
        if not any(c.isdigit() for c in password):
            return False, "Должна быть цифра"
        if not any(c.isupper() for c in password):
            return False, "Должна быть заглавная буква"
        if not any(c.islower() for c in password):
            return False, "Должна быть строчная буква"
        if not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
            return False, "Должен быть спецсимвол"
        return True, "OK"

    def _is_locked(self, username):
        if username not in self.failed_attempts:
            return False, 0
        
        attempts = self.failed_attempts[username]
        if attempts["count"] >= self.MAX_ATTEMPTS:
            elapsed = datetime.datetime.now().timestamp() - attempts["first_attempt"]
            if elapsed < self.LOCKOUT_DURATION:
                remaining = int((self.LOCKOUT_DURATION - elapsed) / 60)
                return True, remaining
            else:
                del self.failed_attempts[username]
        return False, 0


    def register(self, username, password, password_confirm, is_admin=False):
        if not username or not password:
            return False, "Заполните все поля"
        
        if username in self.users:
            return False, "Пользователь существует"
        
        if password != password_confirm:
            return False, "Пароли не совпадают"
            
        valid, msg = self.validate_password(password)
        if not valid:
            return False, msg

        self.users[username] = {
            "hash": self._hash(password),
            "role": "admin" if is_admin else "user",
            "created": str(datetime.datetime.now()),
            "last_login": None
        }
        self._save_db()
        self.log(username, "REGISTER" + (" [ADMIN]" if is_admin else ""))
        return True, "Регистрация успешна"

    def login(self, username, password):
        locked, minutes = self._is_locked(username)
        if locked:
            return False, f"Аккаунт заблокирован. Попробуйте через {minutes} мин."

        user = self.users.get(username)
        if not user or not self._check(password, user["hash"]):
            now = datetime.datetime.now().timestamp()
            if username not in self.failed_attempts:
                self.failed_attempts[username] = {"count": 1, "first_attempt": now}
            else:
                self.failed_attempts[username]["count"] += 1
            
            self.log(username, "FAILED LOGIN")
            
            locked, minutes = self._is_locked(username)
            if locked:
                return False, f"Слишком много попыток. Блокировка на {minutes} мин."
            return False, "Неверный логин или пароль"

        if username in self.failed_attempts:
            del self.failed_attempts[username]
        
        self.users[username]["last_login"] = str(datetime.datetime.now())
        self._save_db()
        self.log(username, "LOGIN SUCCESS")
        return True, "Успешный вход"

    def log(self, user, action):
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                f.write(f"[{timestamp}] {user}: {action}\n")
        except IOError as e:
            print(f" Не удалось записать в лог: {e}")

    def get_user_role(self, username):
        return self.users.get(username, {}).get("role", "user")


# --- UI ---
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("🔐 Secure Auth System")
        self.geometry("420x480")
        self.resizable(False, False)
        
        self.style = ttk.Style(self)
        if 'clam' in self.style.theme_names():
            self.style.theme_use('clam')
        
        self.style.configure("Title.TLabel", font=("Arial", 16, "bold"))
        self.style.configure("Header.TLabel", font=("Arial", 14))
        
        self.sec = SecurityManager()
        self.current_user = None
        self.is_admin_var = tk.IntVar()  # ✅ Переменная для галочки

        self.container = ttk.Frame(self, padding="20")
        self.container.pack(fill="both", expand=True)

        self.bind('<Return>', lambda e: self._on_enter_key())
        self.show_login()

    def _on_enter_key(self):
        for child in self.container.winfo_children():
            if isinstance(child, ttk.Button):
                if child.cget("text") == "Войти":
                    self.do_login()
                    return
                elif child.cget("text") == "Создать":
                    self.do_register()
                    return

    def clear(self):
        for w in self.container.winfo_children():
            w.destroy()

    def show_login(self):
        self.clear()
        self.current_user = None

        ttk.Label(self.container, text="🔐 Вход в систему", style="Title.TLabel").pack(pady=15)
        
        login_frame = ttk.Frame(self.container)
        login_frame.pack(fill="x", pady=5)
        ttk.Label(login_frame, text="Логин:", width=10).pack(side="left")
        self.u = ttk.Entry(login_frame)
        self.u.pack(side="right", fill="x", expand=True, padx=(10, 0))
        self.u.focus_set()

        pass_frame = ttk.Frame(self.container)
        pass_frame.pack(fill="x", pady=5)
        ttk.Label(pass_frame, text="Пароль:", width=10).pack(side="left")
        self.p = ttk.Entry(pass_frame, show="•")
        self.p.pack(side="right", fill="x", expand=True, padx=(10, 0))

        btn_frame = ttk.Frame(self.container)
        btn_frame.pack(pady=20)
        ttk.Button(btn_frame, text="Войти", command=self.do_login, width=15).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="Регистрация", command=self.show_register, width=15).pack(side="left", padx=5)

        ttk.Label(self.container, text="💡 Нажмите Enter для быстрого входа", 
                 font=("Arial", 8), foreground="gray").pack(side="bottom", pady=10)

    def do_login(self):
        username = self.u.get().strip()
        password = self.p.get()
        
        if not username or not password:
            messagebox.showwarning("Внимание", "Заполните все поля")
            return
            
        ok, msg = self.sec.login(username, password)
        if ok:
            self.current_user = username
            self.show_profile()
        else:
            messagebox.showerror("Ошибка", msg)
            if "заблокирован" in msg.lower():
                self.p.config(state="disabled")

    def show_register(self):
        self.clear()
        self.is_admin_var.set(0) 

        ttk.Label(self.container, text="📝 Регистрация", style="Title.TLabel").pack(pady=15)
        
        fields = [
            ("Логин:", "ru"),
            ("Пароль:", "rp"),
            ("Подтверждение:", "rpc")
        ]
        
        for label_text, attr_name in fields:
            frame = ttk.Frame(self.container)
            frame.pack(fill="x", pady=3)
            ttk.Label(frame, text=label_text, width=15).pack(side="left")
            entry = ttk.Entry(frame)
            entry.pack(side="right", fill="x", expand=True, padx=(10, 0))
            if "pass" in label_text.lower() or "Подтверждение" in label_text:
                entry.config(show="•")
            setattr(self, attr_name, entry)
        
        ttk.Label(self.container, 
                 text="• Мин. 8 символов, заглавная, строчная, цифра, спецсимвол",
                 font=("Arial", 8), foreground="gray", justify="left").pack(pady=(5, 5), anchor="w")

        ttk.Checkbutton(self.container, text="Создать как администратор", 
                        variable=self.is_admin_var).pack(pady=5, anchor="w")

        btn_frame = ttk.Frame(self.container)
        btn_frame.pack(pady=10)
        ttk.Button(btn_frame, text="Создать", command=self.do_register, width=15).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="Назад", command=self.show_login, width=15).pack(side="left", padx=5)

    def do_register(self):
        username = self.ru.get().strip()
        password = self.rp.get()
        confirm = self.rpc.get()
        is_admin = bool(self.is_admin_var.get())  
        
        ok, msg = self.sec.register(username, password, confirm, is_admin)
        if ok:
            messagebox.showinfo("Успех", msg)
            self.show_login()
        else:
            messagebox.showerror("Ошибка регистрации", msg)

    def show_profile(self):
        self.clear()
        user = self.sec.users.get(self.current_user, {})

        ttk.Label(self.container, text=f"👤 Добро пожаловать, {self.current_user}!", 
                 style="Header.TLabel").pack(pady=15)
        
        info_frame = ttk.LabelFrame(self.container, text="Информация", padding=10)
        info_frame.pack(fill="x", pady=10)
        
        ttk.Label(info_frame, text=f"Роль: {user.get('role', 'user')}").pack(anchor="w")
        created = user.get('created', 'N/A')
        if created != 'N/A':
            created = created.split('.')[0]
        ttk.Label(info_frame, text=f"Создан: {created}").pack(anchor="w")
        
        last_login = user.get('last_login')
        if last_login:
            last_login = last_login.split('.')[0]
            ttk.Label(info_frame, text=f"Последний вход: {last_login}").pack(anchor="w")

        if self.sec.get_user_role(self.current_user) == 'admin':
            ttk.Button(self.container, text="📋 Просмотр логов", 
                      command=self.show_logs).pack(pady=10)

        ttk.Button(self.container, text="🚪 Выйти", command=self.show_login).pack(pady=20)

    def show_logs(self):
        self.clear()
        ttk.Label(self.container, text="📋 Журнал аудита", style="Title.TLabel").pack(pady=10)
        
        text_frame = ttk.Frame(self.container)
        text_frame.pack(fill="both", expand=True, pady=5)
        
        scrollbar = ttk.Scrollbar(text_frame)
        scrollbar.pack(side="right", fill="y")
        
        text = tk.Text(text_frame, wrap="word", yscrollcommand=scrollbar.set, 
                      font=("Courier", 9), state="disabled")
        text.pack(side="left", fill="both", expand=True)
        scrollbar.config(command=text.yview)

        if os.path.exists(LOG_FILE):
            try:
                with open(LOG_FILE, "r", encoding="utf-8") as f:
                    logs = f.read()
                text.config(state="normal")
                text.insert("1.0", logs)
                text.see("end")
                text.config(state="disabled")
            except Exception as e:
                text.config(state="normal")
                text.insert("1.0", f"Ошибка чтения лога: {e}")
                text.config(state="disabled")
        else:
            text.config(state="normal")
            text.insert("1.0", "Журнал пуст")
            text.config(state="disabled")

        btn_frame = ttk.Frame(self.container)
        btn_frame.pack(pady=10)
        ttk.Button(btn_frame, text="↩ Назад", command=self.show_profile).pack()
        ttk.Button(btn_frame, text="🗑 Очистить логи", 
                  command=lambda: self._clear_logs(text)).pack(pady=5)

    def _clear_logs(self, text_widget):
        if messagebox.askyesno("Подтверждение", "Очистить журнал аудита?"):
            try:
                open(LOG_FILE, "w").close()
                text_widget.config(state="normal")
                text_widget.delete("1.0", tk.END)
                text_widget.insert("1.0", "Журнал очищен")
                text_widget.config(state="disabled")
                self.sec.log("SYSTEM", "LOGS CLEARED")
            except Exception as e:
                messagebox.showerror("Ошибка", f"Не удалось очистить лог: {e}")


if __name__ == "__main__":
    app = App()
    app.mainloop()