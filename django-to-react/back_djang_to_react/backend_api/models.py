from django.contrib.auth.models import AbstractUser, BaseUserManager
from django.db import models
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.password_validation import (
    MinimumLengthValidator,
    CommonPasswordValidator,
    NumericPasswordValidator,
    UserAttributeSimilarityValidator,
)
from django.core.exceptions import ValidationError


# Валидаторы заданы прямо в коде — внешний AUTH_PASSWORD_VALIDATORS не нужен
def _get_password_validators():
    return [
        UserAttributeSimilarityValidator(
            user_attributes=['username'],
            max_similarity=0.7,
        ),
        MinimumLengthValidator(min_length=8),
        CommonPasswordValidator(),
        NumericPasswordValidator(),
    ]


# Model for types access rights
class AccessTypes(models.Model):
    access_type_id    = models.IntegerField(blank=False, primary_key=True)
    access_type_descr = models.CharField(max_length=100, blank=False)

    def __str__(self):
        return f'{self.access_type_id} {self.access_type_descr}'

    class Meta:
        db_table = 'access_types'


class CustomUserManager(BaseUserManager):
    def create_user(self, username, password=None, **extra_fields):
        # Удаляем поля, которых нет в модели
        extra_fields.pop('email', None)
        extra_fields.pop('is_staff', None)
        extra_fields.pop('is_superuser', None)

        # access_type_id передаём явно, чтобы не ловить TypeError на FK
        access_type_id = extra_fields.pop('access_type_id', 1)

        user = self.model(
            username=username,
            access_type_id=access_type_id,
            **extra_fields,
        )

        # Пароль обязателен: проверяем и устанавливаем
        if password is None:
            raise ValidationError('Пароль не может быть пустым.')

        try:
            validate_password(
                password,
                user=user,
                password_validators=_get_password_validators(),
            )
        except ValidationError as e:
            # Собираем человекочитаемые сообщения и коды ошибок
            messages = list(e.messages)
            codes = [err.code for err in e.error_list]
            raise ValidationError(
                f'Пароль не прошёл проверку: {"; ".join(messages)} (коды: {codes})'
            ) from e

        # Пароль валиден — устанавливаем его (хэширование внутри set_password)
        user.set_password(password)

        user.save(using=self._db)
        return user

    def create_superuser(self, username, password=None, **extra_fields):
        extra_fields.setdefault('access_type_id', 1)  # ID для суперпользователя
        return self.create_user(username, password, **extra_fields)


# Класс для настройки работы базового механизма авторизации django
class CustomUser(AbstractUser):
    # Добавляемые атрибуты - все остальные есть в таблице по умолчанию
    access_type = models.ForeignKey(AccessTypes, on_delete=models.SET_DEFAULT, default=1)

    # Отключение лишних атрибутов базовой модели
    is_superuser = None
    first_name   = None
    last_name    = None
    email        = None
    is_staff     = None

    ## Поля по умолчанию:
    ## id          - int8         - NOT NULL, PRIMARY KEY
    ## username    - varchar(150) - NOT NULL, UNIQUE
    ## password    - varchar(128) - NOT NULL
    ## is_active   - bool         - NOT NULL
    ## access_type - int4         - NOT NULL
    ## date_joined - timestamptz  - NOT NULL
    ## last_login  - timestamptz

    # Используем кастомный менеджер
    objects = CustomUserManager()

    class Meta:
        db_table = 'users_list'

    # Убираем ненужные поля из REQUIRED_FIELDS
    REQUIRED_FIELDS = []


# Модель с дополнительной информацией о пользователе
class UserInfo(models.Model):
    user        = models.OneToOneField(CustomUser, on_delete=models.CASCADE, primary_key=True)
    first_name  = models.CharField(max_length=100, blank=True)
    second_name = models.CharField(max_length=100, blank=True)
    email       = models.CharField(max_length=100, blank=True)

    class Meta:
        db_table = 'users_info'
