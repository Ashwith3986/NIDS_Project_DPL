from tensorflow.keras import layers, models, Input
from tensorflow.keras.regularizers import l2

def build_ann(input_dim, num_classes=2):
    inp = Input(shape=(input_dim,))
    x = layers.Dense(256, activation='relu',
                     kernel_regularizer=l2(0.001))(inp)
    x = layers.BatchNormalization()(x)
    x = layers.Dropout(0.4)(x)
    x = layers.Dense(128, activation='relu',
                     kernel_regularizer=l2(0.001))(x)
    x = layers.BatchNormalization()(x)
    x = layers.Dropout(0.3)(x)
    x = layers.Dense(64, activation='relu')(x)
    x = layers.Dropout(0.2)(x)
    x = layers.Dense(num_classes, activation='softmax')(x)
    model = models.Model(inp, x, name='ANN')
    model.compile(optimizer='adam',
                  loss='sparse_categorical_crossentropy',
                  metrics=['accuracy'])
    return model

def build_cnn(input_len, num_classes=2):
    inp = Input(shape=(input_len, 1))
    x = layers.Conv1D(64, kernel_size=5, activation='relu',
                      padding='same')(inp)
    x = layers.BatchNormalization()(x)
    x = layers.MaxPooling1D(pool_size=2)(x)
    x = layers.Conv1D(128, kernel_size=3, activation='relu',
                      padding='same')(x)
    x = layers.BatchNormalization()(x)
    x = layers.MaxPooling1D(pool_size=2)(x)
    x = layers.Conv1D(64, kernel_size=3, activation='relu',
                      padding='same')(x)
    x = layers.GlobalAveragePooling1D()(x)
    x = layers.Dense(128, activation='relu')(x)
    x = layers.Dropout(0.3)(x)
    x = layers.Dense(64, activation='relu')(x)
    x = layers.Dropout(0.2)(x)
    x = layers.Dense(num_classes, activation='softmax')(x)
    model = models.Model(inp, x, name='CNN')
    model.compile(optimizer='adam',
                  loss='sparse_categorical_crossentropy',
                  metrics=['accuracy'])
    return model

def build_cnn_ann_pipeline(input_len, num_classes=2):
    inp = Input(shape=(input_len, 1), name='raw_input')

    # CNN feature extraction block
    x = layers.Conv1D(64, kernel_size=5, activation='relu',
                      padding='same', name='conv1')(inp)
    x = layers.BatchNormalization(name='bn1')(x)
    x = layers.MaxPooling1D(pool_size=2, name='pool1')(x)
    x = layers.Conv1D(128, kernel_size=3, activation='relu',
                      padding='same', name='conv2')(x)
    x = layers.BatchNormalization(name='bn2')(x)
    x = layers.MaxPooling1D(pool_size=2, name='pool2')(x)
    x = layers.Conv1D(64, kernel_size=3, activation='relu',
                      padding='same', name='conv3')(x)
    x = layers.GlobalAveragePooling1D(name='gap')(x)
    cnn_features = layers.Dense(64, activation='relu',
                                name='cnn_feature_vector')(x)
    cnn_features = layers.Dropout(0.3)(cnn_features)

    # ANN classification block
    x = layers.Dense(128, activation='relu',
                     kernel_regularizer=l2(0.001),
                     name='ann_dense1')(cnn_features)
    x = layers.BatchNormalization(name='ann_bn1')(x)
    x = layers.Dropout(0.3)(x)
    x = layers.Dense(64, activation='relu',
                     kernel_regularizer=l2(0.001),
                     name='ann_dense2')(x)
    x = layers.Dropout(0.2)(x)
    output = layers.Dense(num_classes, activation='softmax',
                          name='output')(x)

    model = models.Model(inp, output, name='CNN_ANN_Pipeline')
    model.compile(optimizer='adam',
                  loss='sparse_categorical_crossentropy',
                  metrics=['accuracy'])
    return model
