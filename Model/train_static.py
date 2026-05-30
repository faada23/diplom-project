import os
import joblib
import numpy as np
import lightgbm as lgb
from matplotlib import pyplot as plt
import seaborn as sns
from sklearn.metrics import roc_auc_score, accuracy_score, classification_report, roc_curve, confusion_matrix

import ember


def train_static_model(data_dir):
    print(f"1. Ищем данные в папке: {data_dir}...")

    X_train, y_train, X_test, y_test = ember.read_vectorized_features(data_dir)
    print("Данные успешно загружены в память")

    print("\n2. Фильтрация данных...")
    train_rows = (y_train != -1)
    X_train = X_train[train_rows]
    y_train = y_train[train_rows]

    test_rows = (y_test != -1)
    X_test = X_test[test_rows]
    y_test = y_test[test_rows]

    print(f"Размер ОБУЧАЮЩЕЙ выборки: {X_train.shape[0]} файлов (Признаков: {X_train.shape[1]})")
    print(f"Размер ТЕСТОВОЙ выборки:  {X_test.shape[0]} файлов")

    print("\n3. Инициализация и обучение LightGBM...")

    from ember.features import PEFeatureExtractor

    extractor = PEFeatureExtractor(2)
    feature_names = []

    for fe in extractor.features:

        for i in range(fe.dim):
            feature_names.append(f"{fe.name}_{i}")

    print(f"[+] Сгенерировано {len(feature_names)} имен признаков.")

    train_data = lgb.Dataset(X_train, label=y_train, feature_name=feature_names)

    params = {
        "boosting_type": "gbdt",
        "objective": "binary",
        "metric": "auc",
        "learning_rate": 0.05,
        "num_leaves": 31,
        "n_jobs": -1,
        "verbose": -1
    }


    lgbm_model = lgb.train(params, train_data, num_boost_round=1000)

    print("\n4. Тестирование модели на новых данных...")

    y_pred_prob = lgbm_model.predict(X_test)
    y_pred_class = (y_pred_prob > 0.5).astype(int)

    roc_auc = roc_auc_score(y_test, y_pred_prob)
    accuracy = accuracy_score(y_test, y_pred_class)

    print("-" * 40)
    print(f"ROC-AUC (Площадь под кривой): {roc_auc:.4f} (Идеал = 1.0)")
    print(f"Точность (Accuracy):          {accuracy * 100:.2f}%")
    print("-" * 40)
    print("\nПодробный отчет (Classification Report):")
    print(classification_report(y_test, y_pred_class, target_names=["Чистые (0)", "Вирусы (1)"]))

    print("\n5. Сохранение обученной модели...")
    os.makedirs('weights', exist_ok=True)
    model_path = 'weights/static_lgbm.pkl'
    joblib.dump(lgbm_model, model_path)
    print(f"ГОТОВО! Модель сохранена по пути: {model_path}")

    print("\n[!] Генерация графиков для отчета...")

    fpr, tpr, _ = roc_curve(y_test, y_pred_prob)
    plt.figure(figsize=(8, 6))
    plt.plot(fpr, tpr, label=f'ROC AUC: {roc_auc:.4f}')
    plt.plot([0, 1], [0, 1], 'k--')
    plt.xlabel('False Positive Rate')
    plt.ylabel('True Positive Rate')
    plt.title('ROC Curve (Static ML Model)')
    plt.legend()
    plt.savefig('weights/roc_auc.png')
    print("[+] График ROC-AUC сохранен.")

    cm = confusion_matrix(y_test, y_pred_class)
    plt.figure(figsize=(6, 5))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', xticklabels=['Clean', 'Malware'],
                yticklabels=['Clean', 'Malware'])
    plt.xlabel('Predicted')
    plt.ylabel('Actual')
    plt.title('Confusion Matrix')
    plt.savefig('weights/cm.png')
    print("[+] Матрица ошибок сохранена.")


    plt.figure(figsize=(10, 12))
    lgb.plot_importance(lgbm_model, max_num_features=20, figsize=(10, 8), title='Топ-20 значимых признаков')
    plt.tight_layout()
    plt.savefig('weights/importance.png')
    print("[+] График важности признаков сохранен.")

if __name__ == "__main__":

    dataset_path = "./dataset"
    train_static_model(dataset_path)